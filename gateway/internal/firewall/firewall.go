// Package firewall runs the OWASP Core Rule Set over requests that were already
// allowed. It only watches, and it works beside the traffic: no request waits
// for it, and when it cannot keep up it skips some.
package firewall

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	workers = 2
	queue   = 1000
	// tooHigh is the rule that adds up all others and reports a likely attack.
	tooHigh  = 949110
	maxRules = 20
)

var inspected = promauto.NewCounterVec(prometheus.CounterOpts{Name: "aegis_firewall_requests_total", Help: "Allowed requests given to the firewall, by result."}, []string{"result"})

// Only rules about requests. The engine must never interrupt, and must not keep
// its own log, which would contain request data.
const directives = `
SecRuleEngine DetectionOnly
SecAuditEngine Off
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecRequestBodyLimit 131072
SecRequestBodyInMemoryLimit 131072
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
Include @crs-setup.conf.example
SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:tx.allowed_methods=GET HEAD POST PUT PATCH DELETE OPTIONS"
Include @owasp_crs/REQUEST-*.conf
`

type Request struct {
	Method, URI, Host, IP string
	Header                http.Header
	Body                  []byte
}

type job struct {
	request Request
	report  func(rules []string)
}

type Firewall struct {
	waf  coraza.WAF
	jobs chan job
}

func New() (*Firewall, error) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(directives))
	if err != nil {
		return nil, err
	}
	return &Firewall{waf: waf, jobs: make(chan job, queue)}, nil
}

// Run starts the workers. They end with the process.
func (f *Firewall) Run() {
	for range workers {
		go func() {
			for j := range f.jobs {
				f.work(j)
			}
		}()
	}
}

// Watch queues a request. The report is called later, and only for a match.
func (f *Firewall) Watch(r Request, report func(rules []string)) {
	select {
	case f.jobs <- job{r, report}:
	default:
		inspected.WithLabelValues("skipped").Inc()
	}
}

func (f *Firewall) work(j job) {
	defer func() {
		// A fault in a parser must not stop the gateway.
		if p := recover(); p != nil {
			inspected.WithLabelValues("failed").Inc()
			slog.Error("the firewall failed on a request", "panic", p)
		}
	}()
	rules, err := f.inspect(j.request)
	switch {
	case err != nil:
		inspected.WithLabelValues("failed").Inc()
	case len(rules) > 0:
		inspected.WithLabelValues("match").Inc()
		j.report(rules)
	default:
		inspected.WithLabelValues("clean").Inc()
	}
}

// inspect returns the rules that matched, if together they suggest an attack.
func (f *Firewall) inspect(r Request) ([]string, error) {
	tx := f.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(r.IP, 0, "", 0)
	tx.ProcessURI(r.URI, r.Method, "HTTP/1.1")
	tx.SetServerName(r.Host)
	tx.AddRequestHeader("Host", r.Host)
	for name, values := range r.Header {
		if name := strings.ToLower(name); name == "authorization" || name == "x-api-key" {
			continue // checked elsewhere, and only a source of chance matches
		}
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	tx.ProcessRequestHeaders()
	if len(r.Body) > 0 {
		if _, _, err := tx.WriteRequestBody(r.Body); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		return nil, err
	}
	high, rules := false, []string{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		high = high || id == tooHigh
		// The rules that find something; the others prepare or add up.
		if id >= 911100 && id < 949000 && m.Message() != "" && len(rules) < maxRules {
			rules = append(rules, strconv.Itoa(id))
		}
	}
	if !high {
		return nil, nil
	}
	return rules, nil
}
