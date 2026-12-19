package events

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestClean(t *testing.T) {
	for _, c := range []struct {
		in    string
		limit int
		want  string
	}{
		{"/reset?token=secret", 99, "/reset"}, {"a\x00b", 99, "a?b"}, {"\xffx", 99, "?x"}, {"abcdef", 3, "abc"}, {"aé", 2, "a"},
	} {
		if got := Clean(c.in, c.limit); got != c.want {
			t.Errorf("Clean(%q, %d) = %q, want %q", c.in, c.limit, got, c.want)
		}
	}
}

func event(action string) Event {
	return Event{SchemaVersion: 1, EventID: uuid.New(), OccurredAt: time.Now().UTC(), EventType: "POLICY_BLOCK", Severity: "LOW",
		Action: action, ReasonCode: "IP_BLOCKED", HTTPMethod: "GET", Path: "/", StatusCode: 403, RequestID: uuid.NewString(), GatewayID: "test"}
}

type broker struct {
	sync.Mutex
	down bool
	got  map[uuid.UUID]int
}

func (b *broker) set(down bool) { b.Lock(); b.down = down; b.Unlock() }

func (b *broker) Ping(context.Context) error {
	b.Lock()
	defer b.Unlock()
	if b.down {
		return errors.New("down")
	}
	return nil
}

func (b *broker) Send(_ context.Context, list []Event) []Event {
	b.Lock()
	defer b.Unlock()
	if b.down {
		return list
	}
	for _, e := range list {
		b.got[e.EventID]++
	}
	return nil
}

func (b *broker) missing(want []Event) (n int) {
	b.Lock()
	defer b.Unlock()
	for _, e := range want {
		if b.got[e.EventID] == 0 {
			n++
		}
	}
	return n
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 300 {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out: ", what)
}

func files(dir string) int {
	found, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	return len(found)
}

func TestNothingIsLostInAShortOutage(t *testing.T) {
	b, dir := &broker{got: map[uuid.UUID]int{}, down: true}, t.TempDir()
	q := NewQueue(b, dir)
	var all []Event
	for i := range 2500 {
		e := event("BLOCKED")
		if i%2 == 0 {
			e = event("ALLOWED")
		}
		all = append(all, e)
		q.Emit(e)
	}
	eventually(t, "important events on disk", func() bool { return files(dir) > 0 && len(q.important) == 0 })
	b.set(false)
	eventually(t, "delivery", func() bool { return b.missing(all) == 0 && files(dir) == 0 })
	q.Close(context.Background())
}

func TestRestartDuringAnOutage(t *testing.T) {
	b, dir := &broker{got: map[uuid.UUID]int{}, down: true}, t.TempDir()
	q := NewQueue(b, dir)
	blocked, ok := event("BLOCKED"), event("ALLOWED")
	q.Emit(blocked)
	q.Emit(ok)
	q.Close(context.Background())
	b.set(false)
	// Another gateway finds the file. Half a line from a crash does not matter.
	f, err := os.OpenFile(newSpool(dir).files()[0], os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"schema_version":1,"eve`)
	_ = f.Close()
	next := NewQueue(b, dir)
	eventually(t, "recovery", func() bool { return b.missing([]Event{blocked}) == 0 && files(dir) == 0 })
	next.Close(context.Background())
	if b.missing([]Event{ok}) != 1 {
		t.Error("the ordinary event was not expected to survive")
	}
}

func TestLimits(t *testing.T) {
	defer func(n int, size int64) { queueSize, spoolTotal = n, size }(queueSize, spoolTotal)
	queueSize = 10
	q := &Queue{important: make(chan Event, queueSize), ordinary: make(chan Event, queueSize)}
	for range 100 {
		q.Emit(event("ALLOWED"))
	}
	q.Emit(event("BLOCKED"))
	if len(q.ordinary) != 10 || len(q.important) != 1 {
		t.Error("ordinary events displaced an important one")
	}
	spoolTotal = 2000
	s := newSpool(t.TempDir())
	if err := s.append([]Event{event("BLOCKED")}); err != nil {
		t.Fatal(err)
	}
	if s.append(slices.Repeat([]Event{event("BLOCKED")}, 10)) == nil {
		t.Error("the disk limit was ignored")
	}
}

// A full disk is reported before it is full, and costs only events, never a request.
func TestAFullDiskIsReported(t *testing.T) {
	defer func(size int64) { spoolTotal = size }(spoolTotal)
	spoolTotal = 40_000
	b, dir := &broker{got: map[uuid.UUID]int{}, down: true}, t.TempDir()
	q := NewQueue(b, dir)
	defer q.Close(context.Background())
	if q.SpoolPercent() != 0 {
		t.Error("an empty directory is not empty")
	}
	for range 500 {
		q.Emit(event("BLOCKED")) // never waits, whatever the disk does
	}
	eventually(t, "a full directory", func() bool { return q.SpoolPercent() >= 80 })
	if got := q.SpoolPercent(); got > 100 {
		t.Errorf("%d%% full", got)
	}
}

func TestFilesInUseAreLeftAlone(t *testing.T) {
	dir := t.TempDir()
	writer, other := newSpool(dir), newSpool(dir)
	if err := writer.append([]Event{event("BLOCKED")}); err != nil {
		t.Fatal(err)
	}
	n := 0
	count := func(list []Event) []Event { n += len(list); return nil }
	if !other.recover(count) || n != 0 || files(dir) != 1 {
		t.Error("took a file that another gateway is writing")
	}
	writer.close()
	if !other.recover(count) || n != 1 || files(dir) != 0 {
		t.Error("did not take a file that was left behind")
	}
}
