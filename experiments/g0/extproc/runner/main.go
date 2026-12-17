// Command runner executes experiments S1 and S2 (verify) and S4 (bench).
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	proxy     = "envoy:10000" // ext_proc over TCP
	proxyUDS  = "envoy:10001" // ext_proc over a Unix socket
	proxyBare = "envoy:10002" // no ext_proc
	direct    = "upstream:8080"
)

type stats struct{ Connections, Bytes, Requests int64 }

func getJSON(url string, v any) {
	resp, err := http.Get(url)
	if err != nil {
		fatal("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		fatal("decode %s: %v", url, err)
	}
}

func fatal(f string, a ...any) { fmt.Printf("FATAL "+f+"\n", a...); os.Exit(2) }

func backend() (s stats) { getJSON("http://upstream:8081/stats", &s); return }

// raw sends exact bytes, with an optional pause before the tail, and returns the status code.
func raw(addr, head, tail string) int {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return -1
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	// Write in the background: the proxy may answer, or stop reading, mid-body.
	go func() {
		_, _ = io.WriteString(c, head)
		if tail != "" {
			time.Sleep(200 * time.Millisecond)
			_, _ = io.WriteString(c, tail)
		}
	}()
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return -1
	}
	var code int
	_, _ = fmt.Sscanf(line, "HTTP/1.1 %d", &code)
	return code
}

func request(method, path, id, extra, body string) string {
	s := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: lab\r\nx-test-id: %s\r\nConnection: close\r\n%s", method, path, id, extra)
	if body != "" {
		s += fmt.Sprintf("Content-Length: %d\r\n", len(body))
	}
	return s + "\r\n" + body
}

func verify() {
	failed := 0
	check := func(name string, ok bool, detail string, a ...any) {
		mark := "PASS"
		if !ok {
			mark, failed = "FAIL", failed+1
		}
		fmt.Printf("%s  %-52s %s\n", mark, name, fmt.Sprintf(detail, a...))
	}
	// probe runs one request and returns its status and what the backend received.
	probe := func(addr, head, tail string) (int, stats) {
		a := backend()
		code := raw(addr, head, tail)
		time.Sleep(100 * time.Millisecond)
		b := backend()
		return code, stats{b.Connections - a.Connections, b.Bytes - a.Bytes, b.Requests - a.Requests}
	}
	chunked := func(path, id string) (string, string) {
		return request("POST", path, id, "Transfer-Encoding: chunked\r\n", "") + "5\r\nhello\r\n", "4\r\nevil\r\n0\r\n\r\n"
	}

	fmt.Println("== S1: does the backend receive anything before the verdict?")
	for _, l := range []struct{ name, addr string }{{"tcp", proxy}, {"uds", proxyUDS}} {
		code, d := probe(l.addr, request("GET", "/deny-headers", "s1a"+l.name, "", ""), "")
		check("deny on headers, "+l.name, code == 403 && d.Bytes == 0, "status=%d backend_bytes=%d", code, d.Bytes)
		code, d = probe(l.addr, request("POST", "/buffered/x", "s1b"+l.name, "", "evil"), "")
		check("deny on buffered body, "+l.name, code == 403 && d.Bytes == 0, "status=%d backend_bytes=%d", code, d.Bytes)
		h, t := chunked("/buffered-raw", "s1c"+l.name)
		code, d = probe(l.addr, h, t)
		check("deny on slow chunked buffered body, "+l.name, code == 403 && d.Bytes == 0, "status=%d backend_bytes=%d", code, d.Bytes)
		code, d = probe(l.addr, request("POST", "/buffered/x", "s1d"+l.name, "", "good"), "")
		check("allowed body is forwarded, "+l.name, code == 200 && d.Requests == 1, "status=%d backend_requests=%d", code, d.Requests)
	}
	h, t := chunked("/streamed", "s1e")
	code, d := probe(proxy, h, t)
	check("control: streamed mode DOES leak (detector works)", d.Bytes > 0, "status=%d backend_bytes=%d", code, d.Bytes)
	var seen []string
	getJSON("http://extproc:9001/seen?id=s1dtcp", &seen)
	check("body mode is chosen per request", strings.Join(seen, ",") == "request_headers,request_body,response_headers", "phases=%v", seen)
	big := strings.Repeat("a", 200_000)
	code, d = probe(proxy, request("POST", "/buffered/x", "s1big", "", big), "")
	check("oversized body refused by our own limit", code == 413 && d.Bytes == 0, "status=%d backend_bytes=%d", code, d.Bytes)
	h, t = chunked("/buffered/x", "s1len")
	code, d = probe(proxy, h, t)
	check("undeclared body length refused", code == 411 && d.Bytes == 0, "status=%d backend_bytes=%d", code, d.Bytes)
	began := time.Now()
	code, d = probe(proxy, request("POST", "/buffered-raw", "s1hang", "", big), "")
	check("backstop: hang without our limit ends by timeout", code != 200 && d.Bytes == 0 && time.Since(began) < 5*time.Second,
		"status=%d after %.1fs backend_bytes=%d", code, time.Since(began).Seconds(), d.Bytes)
	code, d = probe(proxy, request("GET", "/inspect-response/leak", "s1r", "", ""), "")
	check("response body can be withheld", code == 502, "status=%d (backend did run: requests=%d)", code, d.Requests)
	code, d = probe(proxy, request("GET", "/hang", "s1t", "", ""), "")
	check("processor timeout fails closed", code >= 500 && d.Bytes == 0, "status=%d backend_bytes=%d", code, d.Bytes)

	fmt.Println("== S2: which Envoy-generated replies does the processor see?")
	for _, c := range []struct {
		name, id, req string
		want          int
	}{
		{"no route (404)", "s2-noroute", request("GET", "/noroute", "s2-noroute", "", ""), 404},
		{"backend down (503)", "s2-down", request("GET", "/down", "s2-down", "", ""), 503},
		{"encoded slash (400)", "s2-slash", request("GET", "/a%2fb", "s2-slash", "", ""), 400},
		{"underscore header (connection closed)", "s2-under", request("GET", "/ok", "s2-under", "x_user: admin\r\n", ""), -1},
		{"CL and TE conflict (connection closed)", "s2-clte", "POST /ok HTTP/1.1\r\nHost: lab\r\nx-test-id: s2-clte\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", -1},
		{"headers too large (connection closed)", "s2-hdr", request("GET", "/ok", "s2-hdr", "x-big: "+strings.Repeat("a", 70_000)+"\r\n", ""), -1},
		{"not HTTP (connection closed)", "s2-garbage", "garbage\r\n\r\n", -1},
	} {
		code, d := probe(proxy, c.req, "")
		var phases []string
		getJSON("http://extproc:9001/seen?id="+c.id, &phases)
		check(c.name, code == c.want && d.Bytes == 0, "status=%d processor_saw=%v", code, phases)
	}

	fmt.Println("== Processor killed")
	_, _ = http.Get("http://extproc:9001/crash")
	code, d = probe(proxy, request("GET", "/ok", "s1k", "", ""), "")
	check("dead processor fails closed", code >= 500 && d.Bytes == 0, "status=%d backend_bytes=%d", code, d.Bytes)

	if failed > 0 {
		fmt.Printf("%d check(s) failed\n", failed)
		os.Exit(1)
	}
	fmt.Println("all checks passed")
}

// load sends at a constant arrival rate and measures from the scheduled time,
// so a slow server cannot hide latency by slowing the load down.
func load(url string, body bool, rps int, dur time.Duration) (lat []time.Duration, errs int) {
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 512}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	n := int(dur.Seconds()) * rps
	gap := time.Second / time.Duration(rps)
	start := time.Now()
	for i := range n {
		due := start.Add(time.Duration(i) * gap)
		time.Sleep(time.Until(due))
		wg.Go(func() {
			method, rd := "GET", io.Reader(nil)
			if body {
				method, rd = "POST", strings.NewReader(strings.Repeat("a", 1024))
			}
			req, _ := http.NewRequest(method, url, rd)
			resp, err := client.Do(req)
			ok := err == nil
			if ok {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				ok = resp.StatusCode == 200
			}
			took := time.Since(due)
			mu.Lock()
			defer mu.Unlock()
			if !ok {
				errs++
			}
			lat = append(lat, took)
		})
	}
	wg.Wait()
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	return
}

func bench() {
	fmt.Println("== S4: latency at 1000 req/s, constant arrival rate, 15 s per run, 3 rounds")
	fmt.Printf("%-34s %8s %8s %8s %6s\n", "path", "p50 ms", "p95 ms", "p99 ms", "errors")
	cases := []struct {
		name, url string
		body      bool
	}{
		{"direct to backend", "http://" + direct + "/ok", false},
		{"envoy only", "http://" + proxyBare + "/ok", false},
		{"envoy + ext_proc tcp, headers", "http://" + proxy + "/ok", false},
		{"envoy + ext_proc uds, headers", "http://" + proxyUDS + "/ok", false},
		{"envoy + ext_proc tcp, 1 KB body", "http://" + proxy + "/buffered/x", true},
		{"envoy + ext_proc uds, 1 KB body", "http://" + proxyUDS + "/buffered/x", true},
	}
	for _, c := range cases {
		load(c.url, c.body, 500, 3*time.Second) // warm-up
	}
	for round := 1; round <= 3; round++ {
		for _, c := range cases {
			l, errs := load(c.url, c.body, 1000, 15*time.Second)
			q := func(p float64) float64 { return float64(l[int(p*float64(len(l)-1))].Microseconds()) / 1000 }
			fmt.Printf("%-34s %8.2f %8.2f %8.2f %6d\n", fmt.Sprintf("%d %s", round, c.name), q(.5), q(.95), q(.99), errs)
		}
	}
}

// waitReady blocks until every listener can complete a request.
func waitReady() {
	for _, addr := range []string{proxy, proxyUDS, proxyBare} {
		deadline := time.Now().Add(30 * time.Second)
		for raw(addr, request("GET", "/ok", "", "", ""), "") != 200 {
			if time.Now().After(deadline) {
				fatal("%s not ready", addr)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
}

func main() {
	waitReady()
	if len(os.Args) == 2 && os.Args[1] == "bench" {
		bench()
		return
	}
	verify()
}
