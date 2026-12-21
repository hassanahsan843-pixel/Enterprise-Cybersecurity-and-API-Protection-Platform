// Package search copies security events into OpenSearch, where analysts can
// search them. The database stays the record: if this stops, search falls
// behind and nothing else changes. Queries come only from the control plane,
// which adds the tenant filter to every one (ADR 0020).
package search

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
)

// RetentionDays is how long events stay searchable. The database keeps them
// as its own partitions say.
const RetentionDays = 30

var (
	indexed = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_search_indexed_total", Help: "Events copied to search."})
	refused = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_search_refused_total", Help: "Events search would not take; they stay in the database."})
)

// Indexer reads the event stream with its own consumer group.
type Indexer struct {
	Connect func(...kgo.Opt) (*kgo.Client, error)
	URL     string // OpenSearch, e.g. https://opensearch:9200
	// The only certificate authority trusted for URL (PEM), and this client's login.
	CA             []byte
	User, Password string
	Prefix         string // index names start with this, e.g. "events"
	Group          string // consumer group; "index" when empty
	Topic          string // pipeline.Standard.Raw when empty
	HTTP           *http.Client
	once           sync.Once
	ready          atomic.Bool
}

func (x *Indexer) Ready() bool { return x.ready.Load() }

func (x *Indexer) client() *http.Client {
	x.once.Do(func() {
		if x.HTTP == nil {
			x.HTTP = Client(x.CA)
		}
	})
	return x.HTTP
}

// Client trusts only ca when it is given, and the system's authorities otherwise.
func Client(ca []byte) *http.Client {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(ca) > 0 {
		config.RootCAs = x509.NewCertPool()
		config.RootCAs.AppendCertsFromPEM(ca)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = config
	return &http.Client{Timeout: 10 * time.Second, Transport: transport}
}

// IndexName is the daily index an event belongs in, by when it happened.
func (x *Indexer) IndexName(e events.Event) string {
	return x.Prefix + "-" + e.OccurredAt.UTC().Format("2006.01.02")
}

func (x *Indexer) Run(ctx context.Context) {
	for ctx.Err() == nil {
		err := x.Setup(ctx)
		if err == nil {
			err = x.work(ctx)
		}
		if err != nil && ctx.Err() == nil {
			x.ready.Store(false)
			slog.Warn("indexing interrupted", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}
}

// Setup creates the index template and the retention policy. It can run again at any time.
func (x *Indexer) Setup(ctx context.Context) error {
	if err := x.put(ctx, "/_index_template/"+x.Prefix, Template(x.Prefix)); err != nil {
		return fmt.Errorf("index template: %w", err)
	}
	policy := "/_plugins/_ism/policies/" + x.Prefix + "-retention"
	err := x.put(ctx, policy, Retention(x.Prefix))
	var status statusError
	if errors.As(err, &status) && status == http.StatusConflict {
		err = nil // already there; a change of retention is a new policy name
	}
	if err != nil {
		return fmt.Errorf("retention policy: %w", err)
	}
	return nil
}

type statusError int

func (s statusError) Error() string { return fmt.Sprintf("OpenSearch answered %d", int(s)) }

func (x *Indexer) put(ctx context.Context, path string, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	_, err = x.send(ctx, http.MethodPut, path, "application/json", data)
	return err
}

func (x *Indexer) send(ctx context.Context, method, path, kind string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(x.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", kind)
	if x.User != "" {
		req.SetBasicAuth(x.User, x.Password)
	}
	resp, err := x.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return out, statusError(resp.StatusCode)
	}
	return out, nil
}

func (x *Indexer) work(ctx context.Context) error {
	group, topic := x.Group, x.Topic
	if group == "" {
		group = "index"
	}
	if topic == "" {
		topic = pipeline.Standard.Raw
	}
	client, err := x.Connect(kgo.ConsumerGroup(group), kgo.ConsumeTopics(topic), kgo.DisableAutoCommit(),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.FetchMaxWait(500*time.Millisecond))
	if err != nil {
		return err
	}
	defer client.Close()
	x.ready.Store(true)
	for {
		poll, cancel := context.WithTimeout(ctx, time.Second)
		fetches := client.PollRecords(poll, 2000)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		for _, f := range fetches.Errors() {
			if !errors.Is(f.Err, context.DeadlineExceeded) {
				return f.Err
			}
		}
		var batch []events.Event
		for _, r := range fetches.Records() {
			// The processor deals with messages that cannot be read; platform
			// events have no tenant and are not searchable here.
			if e, err := pipeline.Parse(r.Value); err == nil && e.TenantID != nil {
				batch = append(batch, e)
			}
		}
		if err := x.Index(ctx, batch); err != nil {
			return err // nothing committed: the batch comes again, and the IDs make that harmless
		}
		if err := client.CommitUncommittedOffsets(ctx); err != nil {
			return err
		}
	}
}

// Index writes events in one bulk request. Each event's ID is its document ID,
// so writing one twice changes nothing. An event the index refuses is counted
// and skipped; an overloaded or failing cluster is an error, so the batch is retried.
func (x *Indexer) Index(ctx context.Context, batch []events.Event) error {
	if len(batch) == 0 {
		return nil
	}
	var body bytes.Buffer
	for _, e := range batch {
		action, _ := json.Marshal(map[string]any{"index": map[string]string{"_index": x.IndexName(e), "_id": e.EventID.String()}})
		doc, err := json.Marshal(e)
		if err != nil {
			return err
		}
		body.Write(action)
		body.WriteByte('\n')
		body.Write(doc)
		body.WriteByte('\n')
	}
	out, err := x.send(ctx, http.MethodPost, "/_bulk", "application/x-ndjson", body.Bytes())
	if err != nil {
		return err
	}
	var reply struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
			Error  *struct {
				Type string `json:"type"`
			} `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &reply); err != nil {
		return fmt.Errorf("bulk reply: %w", err)
	}
	bad := 0
	for _, item := range reply.Items {
		for _, result := range item {
			switch {
			case result.Status == http.StatusTooManyRequests || result.Status >= 500:
				return statusError(result.Status)
			case result.Status >= 300:
				bad++
				if result.Error != nil {
					slog.Warn("search refused an event", "type", result.Error.Type)
				}
			}
		}
	}
	refused.Add(float64(bad))
	indexed.Add(float64(len(batch) - bad))
	return nil
}

// Template maps every field of a security event. Unknown fields are refused,
// so a mistake shows instead of creating fields nobody filters on.
func Template(prefix string) map[string]any {
	keyword := map[string]any{"type": "keyword", "ignore_above": 512}
	fields := map[string]any{
		"schema_version": map[string]any{"type": "short"},
		"event_id":       keyword, "tenant_id": keyword, "event_type": keyword, "severity": keyword,
		"action": keyword, "reason_code": keyword, "principal_kind": keyword, "principal_id": keyword,
		"principal_roles": keyword, "api_id": keyword, "route": keyword, "http_method": keyword,
		"policy_id": keyword, "request_id": keyword, "gateway_id": keyword, "user_agent_hash": keyword,
		"rules":         keyword,
		"occurred_at":   map[string]any{"type": "date"},
		"source_ip":     map[string]any{"type": "ip"},
		"status_code":   map[string]any{"type": "integer"},
		"latency_us":    map[string]any{"type": "long"},
		"request_bytes": map[string]any{"type": "long"},
		// Paths are searched by words as well as matched exactly.
		"path": map[string]any{"type": "text", "fields": map[string]any{"exact": keyword}},
	}
	return map[string]any{
		"index_patterns": []string{prefix + "-*"},
		"template": map[string]any{
			"settings": map[string]any{"number_of_shards": 1, "number_of_replicas": 0, "refresh_interval": "2s"},
			"mappings": map[string]any{"dynamic": "strict", "properties": fields},
		},
	}
}

// Retention deletes daily indices once they are older than RetentionDays.
func Retention(prefix string) map[string]any {
	return map[string]any{"policy": map[string]any{
		"description":   "Searchable events are kept for a limited time.",
		"default_state": "hot",
		"states": []any{
			map[string]any{"name": "hot", "actions": []any{}, "transitions": []any{
				map[string]any{"state_name": "delete", "conditions": map[string]any{"min_index_age": fmt.Sprintf("%dd", RetentionDays)}},
			}},
			map[string]any{"name": "delete", "actions": []any{map[string]any{"delete": map[string]any{}}}, "transitions": []any{}},
		},
		"ism_template": []any{map[string]any{"index_patterns": []string{prefix + "-*"}, "priority": 100}},
	}}
}
