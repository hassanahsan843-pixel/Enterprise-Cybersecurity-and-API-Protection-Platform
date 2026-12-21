// Package pipeline carries events from the gateways through Kafka into the
// database.
package pipeline

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/plain"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls"
)

// Topics used by one pipeline. Tests use their own.
type Topics struct{ Raw, Dead, Group string }

var Standard = Topics{Raw: "events.raw.v1", Dead: "events.raw.v1.dlq", Group: "store"}

// Features carries one row per client and minute to the scoring worker. Rows are
// only useful while fresh, so they are kept a day.
const Features = "features.v1"

const day = 24 * time.Hour

// Connect creates a client. It does not wait for the broker.
func Connect(user string, opts ...kgo.Opt) (*kgo.Client, error) {
	address, password := os.Getenv("AEGIS_KAFKA_ADDR"), os.Getenv("AEGIS_KAFKA_PASSWORD")
	if address == "" || password == "" {
		return nil, errors.New("AEGIS_KAFKA_ADDR and AEGIS_KAFKA_PASSWORD are required")
	}
	secure, err := labtls.ClientFromEnv()
	if err != nil {
		return nil, fmt.Errorf("kafka: %w", err)
	}
	return Dial(address, user, password, secure, opts...)
}

// Dial is Connect with everything given. The password only ever travels inside
// TLS: there is no plaintext listener to send it to.
func Dial(address, user, password string, secure *tls.Config, opts ...kgo.Opt) (*kgo.Client, error) {
	if secure == nil {
		return nil, errors.New("kafka: TLS settings are required")
	}
	return kgo.NewClient(append([]kgo.Opt{
		kgo.SeedBrokers(address), kgo.ClientID(user), kgo.DialTLSConfig(secure.Clone()),
		kgo.SASL(plain.Auth{User: user, Pass: password}.AsMechanism()),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		// Consumers recognise duplicates, so the broker does not have to. This
		// lets a delivery be given up at any time.
		kgo.DisableIdempotentWrite(),
		kgo.ProducerLinger(0), kgo.DialTimeout(time.Second), kgo.RecordDeliveryTimeout(2 * time.Second),
	}, opts...)...)
}

// Sender delivers the gateway's events.
type Sender struct {
	Client *kgo.Client
	Topic  string // Standard.Raw when empty
}

func (s Sender) Ping(ctx context.Context) error { return s.Client.Ping(ctx) }

func (s Sender) Send(ctx context.Context, list []events.Event) (failed []events.Event) {
	topic := s.Topic
	if topic == "" {
		topic = Standard.Raw
	}
	records := make([]*kgo.Record, 0, len(list))
	byRecord := make(map[*kgo.Record]events.Event, len(list))
	for _, e := range list {
		value, err := json.Marshal(e)
		if err != nil { // impossible for this type
			slog.Error("event encoding failed", "error", err)
			continue
		}
		r := &kgo.Record{Topic: topic, Key: []byte(e.Key()), Value: value}
		records, byRecord[r] = append(records, r), e
	}
	var last error
	for _, result := range s.Client.ProduceSync(ctx, records...) {
		if result.Err != nil {
			failed, last = append(failed, byRecord[result.Record]), result.Err
		}
	}
	if last != nil {
		slog.Warn("events not delivered", "error", last, "events", len(failed))
	}
	return failed
}

// Prepare creates the topics and gives each user only the rights it needs.
func Prepare() error {
	client, err := Connect("admin")
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return Setup(ctx, kadm.NewClient(client), Standard, 6, 1)
}

// Setup creates what is missing, so it can run again at any time.
func Setup(ctx context.Context, admin *kadm.Client, t Topics, partitions int32, replicas int16) error {
	for topic, keep := range map[string]time.Duration{t.Raw: 7 * day, t.Dead: 30 * day, Features: day} {
		size := "1073741824" // per partition, so a flood cannot fill the disk
		ms := fmt.Sprint(keep.Milliseconds())
		made, err := admin.CreateTopic(ctx, partitions, replicas, map[string]*string{"retention.ms": &ms, "retention.bytes": &size}, topic)
		if err == nil {
			err = made.Err
		}
		if err != nil && !errors.Is(err, kerr.TopicAlreadyExists) {
			return fmt.Errorf("topic %s: %w", topic, err)
		}
	}
	for _, rule := range []*kadm.ACLBuilder{
		kadm.NewACLs().Allow("User:gateway").Topics(t.Raw).Operations(kadm.OpWrite, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:detector").Topics(t.Raw).Operations(kadm.OpRead, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:processor").Topics(t.Raw).Operations(kadm.OpRead, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:processor").Topics(t.Dead).Operations(kadm.OpWrite, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:processor").Groups(t.Group).Operations(kadm.OpRead, kadm.OpDescribe),
		// Features are computed from events; the scoring worker sees only features.
		kadm.NewACLs().Allow("User:features").Topics(t.Raw).Operations(kadm.OpRead, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:features").Groups("features").Operations(kadm.OpRead, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:features").Topics(Features).Operations(kadm.OpWrite, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:ml").Topics(Features).Operations(kadm.OpRead, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:ml").Groups("ml").Operations(kadm.OpRead, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:indexer").Topics(t.Raw).Operations(kadm.OpRead, kadm.OpDescribe),
		kadm.NewACLs().Allow("User:indexer").Groups("index").Operations(kadm.OpRead, kadm.OpDescribe),
	} {
		made, err := admin.CreateACLs(ctx, rule.AllowHosts().ResourcePatternType(kadm.ACLPatternLiteral))
		if err != nil {
			return err
		}
		for _, m := range made {
			if m.Err != nil {
				return fmt.Errorf("rights of %s on %s: %w", m.Principal, m.Name, m.Err)
			}
		}
	}
	slog.Info("topics and rights are ready")
	return nil
}
