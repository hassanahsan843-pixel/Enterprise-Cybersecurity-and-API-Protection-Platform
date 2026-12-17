// Command upstream is a backend that counts every byte it receives at the TCP
// layer, so a test can prove that nothing reached it, not even headers.
package main

import (
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

var conns, bytesIn, requests atomic.Int64

type countingConn struct{ net.Conn }

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	bytesIn.Add(int64(n))
	return n, err
}

type countingListener struct{ net.Listener }

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	conns.Add(1)
	return countingConn{c}, nil
}

func main() {
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]int64{
				"connections": conns.Load(), "bytes": bytesIn.Load(), "requests": requests.Load(),
			})
		})
		log.Fatal(http.ListenAndServe(":8081", mux))
	}()
	l, err := net.Listen("tcp", ":8080")
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.Serve(countingListener{l}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/inspect-response/leak") {
			_, _ = io.WriteString(w, `{"ssn":"SECRET"}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})))
}
