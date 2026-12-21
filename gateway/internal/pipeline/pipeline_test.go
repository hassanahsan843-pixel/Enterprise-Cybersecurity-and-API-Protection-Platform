package pipeline

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls/labtest"
)

func event() events.Event {
	return events.Event{SchemaVersion: 1, EventID: uuid.New(), OccurredAt: time.Now().UTC(), EventType: "POLICY_BLOCK", Severity: "LOW",
		Action: "BLOCKED", ReasonCode: "IP_BLOCKED", HTTPMethod: "GET", Path: "/", StatusCode: 403, RequestID: uuid.NewString(), GatewayID: "test"}
}

func TestParse(t *testing.T) {
	good, _ := json.Marshal(event())
	if _, err := Parse(good); err != nil {
		t.Fatal(err)
	}
	early := event() // refused by Envoy before it read the request
	early.HTTPMethod, early.Path, early.RequestID = "", "", ""
	if data, _ := json.Marshal(early); true {
		if _, err := Parse(data); err != nil {
			t.Error(err)
		}
	}
	watched := event()
	watched.PrincipalKind, watched.PrincipalID, watched.Rules = events.Ptr("backend"), events.Ptr("bank"), []string{"942100"}
	if data, _ := json.Marshal(watched); true {
		if _, err := Parse(data); err != nil {
			t.Error(err)
		}
	}
	change := func(old, new string) string {
		if !strings.Contains(string(good), old) {
			t.Fatal("nothing to replace: ", old)
		}
		return strings.Replace(string(good), old, new, 1)
	}
	for name, bad := range map[string]string{
		"not JSON": "x", "empty": "", "a list": "[]", "nothing inside": "{}", "two values": string(good) + "{}",
		"unknown field": change("{", `{"password":"x",`), "newer version": change(`"schema_version":1`, `"schema_version":2`),
		"unknown action": change("BLOCKED", "DELETED"), "bad reason": change("IP_BLOCKED", "x'; --"),
		"bad tenant": change(`"tenant_id":null`, `"tenant_id":"1"`), "long path": change(`"path":"/"`, `"path":"`+strings.Repeat("a", 2000)+`"`),
		"too large": change("{", "{"+strings.Repeat(" ", maxMessage)), "rule with content": change(`"latency_us":0`, `"latency_us":0,"rules":["x'; --"]`), "unknown kind": change(`"principal_kind":null`, `"principal_kind":"robot"`),
		"negative size": change(`"latency_us":0`, `"latency_us":0,"request_bytes":-1`), "agent text": change(`"latency_us":0`, `"latency_us":0,"user_agent_hash":"Mozilla/5.0 (X11)"`),
		"negative time": change(`"latency_us":0`, `"latency_us":-1`),
	} {
		_, err := Parse([]byte(bad))
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(err.Error(), "--") || strings.Contains(err.Error(), "password") {
			t.Errorf("%s: the error repeats the content: %v", name, err)
		}
	}
}

func value(c prometheus.Counter) float64 {
	m := &dto.Metric{}
	if err := c.Write(m); err != nil {
		panic(err)
	}
	return m.GetCounter().GetValue()
}

func broker(t *testing.T, user string, opts ...kgo.Opt) *kgo.Client {
	t.Helper()
	address := os.Getenv("TEST_KAFKA_ADDR")
	if address == "" {
		t.Skip("TEST_KAFKA_ADDR is not set")
	}
	c, err := Dial(address, user, os.Getenv("TEST_KAFKA_"+strings.ToUpper(user)), labtest.TLS(t), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func prepared(t *testing.T) Topics {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id := "test-" + uuid.NewString()
	topics := Topics{Raw: id, Dead: id + ".dlq", Group: id}
	admin := kadm.NewClient(broker(t, "admin"))
	for range 2 { // a second run changes nothing
		if err := Setup(ctx, admin, topics, 2, 1); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = admin.DeleteTopics(context.Background(), topics.Raw, topics.Dead) })
	return topics
}

func TestRights(t *testing.T) {
	topics := prepared(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	write := func(c *kgo.Client, topic string) error {
		return c.ProduceSync(ctx, &kgo.Record{Topic: topic, Value: []byte("x")}).FirstErr()
	}
	gateway, processor := broker(t, "gateway"), broker(t, "processor")
	if err := write(gateway, topics.Raw); err != nil {
		t.Error("the gateway cannot write events: ", err)
	}
	if write(gateway, topics.Dead) == nil || write(processor, topics.Raw) == nil {
		t.Error("someone wrote where they must not")
	}
	// A stolen gateway password must not reveal other events.
	reader := broker(t, "gateway", kgo.ConsumeTopics(topics.Raw), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	limited, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if got := reader.PollFetches(limited); len(got.Records()) > 0 {
		t.Error("the gateway can read events")
	}
	if gone, err := kadm.NewClient(gateway).DeleteTopics(ctx, topics.Raw); err == nil && gone.Error() == nil {
		t.Error("the gateway deleted a topic")
	}
	for user, password := range map[string]string{"gateway": "wrong", "nobody": ""} {
		c, err := Dial(os.Getenv("TEST_KAFKA_ADDR"), user, password, labtest.TLS(t))
		if err != nil {
			t.Fatal(err)
		}
		if write(c, topics.Raw) == nil {
			t.Errorf("%s got in with a wrong password", user)
		}
		c.Close()
	}
}

func TestPipeline(t *testing.T) {
	topics := prepared(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool := labtest.Pool(t, ctx, os.Getenv("TEST_EVENTS_URL"))

	sender := Sender{Client: broker(t, "gateway"), Topic: topics.Raw}
	twice, foreign := event(), event()
	foreign.Path = "a\x00b" // the parser accepts it and PostgreSQL does not
	list := []events.Event{twice, foreign, twice}
	for range 50 {
		list = append(list, event())
	}
	if failed := sender.Send(ctx, list); len(failed) > 0 {
		t.Fatal(len(failed), " not sent")
	}
	if err := sender.Client.ProduceSync(ctx, &kgo.Record{Topic: topics.Raw, Value: []byte("junk")}).FirstErr(); err != nil {
		t.Fatal(err)
	}

	wait := func(what string, ok func() bool) {
		t.Helper()
		for !ok() {
			if ctx.Err() != nil {
				t.Fatal("timed out: ", what)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	start := func() (stop func()) {
		p := &Processor{Pool: pool, Topics: topics}
		p.Client = broker(t, "processor", p.Consumer()...)
		running, end := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { p.Run(running); close(done) }()
		return func() { end(); <-done; p.Client.Close() }
	}
	was := []float64{value(stored), value(duplicates), value(dead)}
	now := func() [3]float64 {
		return [3]float64{value(stored) - was[0], value(duplicates) - was[1], value(dead) - was[2]}
	}
	stop := start()
	wait("first run", func() bool { got := now(); return got[0]+got[1]+got[2] >= 54 })
	if got := now(); got != [3]float64{51, 1, 2} {
		t.Errorf("stored, duplicate, dead: %v", got)
	}
	stop()

	// Nothing is read twice after a restart, and dead messages can be sent again.
	stop = start()
	if n, err := replayDead(broker(t, "admin"), topics); n != 2 || err != nil {
		t.Errorf("replayed %d, %v", n, err)
	}
	wait("second run", func() bool { return now()[2] >= 4 })
	if got := now(); got != [3]float64{51, 1, 4} {
		t.Errorf("after a restart: %v", got)
	}
	stop()
}
