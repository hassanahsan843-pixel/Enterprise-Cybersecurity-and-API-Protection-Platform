package labtls_test

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls/labtest"
)

// slowDoor stands before Redis, takes 100 ms to let a new connection in, and can be shut.
type slowDoor struct {
	addr, to string
	mu       sync.Mutex
	listener net.Listener
	open     []net.Conn
}

func (d *slowDoor) start(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", d.addr)
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.addr, d.listener = l.Addr().String(), l
	d.mu.Unlock()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				time.Sleep(100 * time.Millisecond)
				up, err := net.Dial("tcp", d.to)
				if err != nil {
					_ = c.Close()
					return
				}
				d.mu.Lock()
				d.open = append(d.open, c, up)
				d.mu.Unlock()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
				_ = c.Close()
			}()
		}
	}()
}

func (d *slowDoor) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	_ = d.listener.Close()
	for _, c := range d.open {
		_ = c.Close()
	}
	d.open = nil
}

// After Redis was away, the first payment must not be the one that pays for a new connection.
func TestRedisIsWarmAgainAfterAnOutage(t *testing.T) {
	to := os.Getenv("TEST_REDIS_ADDR")
	if to == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	door := &slowDoor{addr: "127.0.0.1:0", to: to}
	door.start(t)
	t.Cleanup(door.stop)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := labtest.Redis(t, door.addr, os.Getenv("TEST_REDIS_PASSWORD"))
	go labtls.KeepWarm(ctx, c)

	ask := func() error { // as ratelimit.Ask does
		ctx, cancel := context.WithTimeout(ctx, 75*time.Millisecond)
		defer cancel()
		return c.Ping(ctx).Err()
	}
	if err := ask(); err != nil {
		t.Fatal("before: ", err)
	}
	door.stop()
	for range 5 {
		if ask() == nil {
			t.Fatal("it answered while it was away")
		}
	}
	time.Sleep(time.Second)
	door.start(t)
	time.Sleep(2 * time.Second)
	for i := range 5 {
		if err := ask(); err != nil {
			t.Fatalf("request %d after it came back: %v", i+1, err)
		}
	}
}
