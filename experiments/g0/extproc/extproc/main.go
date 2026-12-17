// Command extproc is a minimal Envoy external processor for the G0 experiments.
// The path prefix selects the behaviour under test.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
)

// verdictDelay gives a leaking proxy time to reveal itself before the verdict.
const verdictDelay = 400 * time.Millisecond

// maxBody is enforced here because Envoy's own buffer limit is unreliable when
// the body arrives before the header verdict: it lets some oversized bodies
// through and hangs on others.
const maxBody = 65536

type server struct {
	extprocv3.UnimplementedExternalProcessorServer
	mu   sync.Mutex
	seen map[string][]string // test id -> phases observed
}

func (s *server) record(id, phase string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen[id] = append(s.seen[id], phase)
}

func header(h *extprocv3.HttpHeaders, name string) string {
	for _, v := range h.GetHeaders().GetHeaders() {
		if v.GetKey() == name {
			if len(v.GetRawValue()) > 0 {
				return string(v.GetRawValue())
			}
			return v.GetValue()
		}
	}
	return ""
}

func deny(code typev3.StatusCode) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: code},
			Body:   []byte(`{"error":"blocked"}`),
		},
	}}
}

func (s *server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	var path, id string
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		resp := &extprocv3.ProcessingResponse{}
		switch r := req.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			path, id = header(r.RequestHeaders, ":path"), header(r.RequestHeaders, "x-test-id")
			s.record(id, "request_headers")
			if strings.HasPrefix(path, "/deny-headers") {
				resp = deny(typev3.StatusCode_Forbidden)
				break
			}
			if strings.HasPrefix(path, "/buffered/") && !r.RequestHeaders.GetEndOfStream() {
				n, err := strconv.ParseInt(header(r.RequestHeaders, "content-length"), 10, 64)
				if err != nil {
					resp = deny(typev3.StatusCode_LengthRequired)
					break
				}
				if n > maxBody {
					resp = deny(typev3.StatusCode_PayloadTooLarge)
					break
				}
			}
			if strings.HasPrefix(path, "/hang") {
				time.Sleep(3 * time.Second)
			}
			resp.Response = &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{}}
			mode := &filterv3.ProcessingMode{ResponseHeaderMode: filterv3.ProcessingMode_SEND}
			switch {
			case strings.HasPrefix(path, "/buffered"):
				mode.RequestBodyMode = filterv3.ProcessingMode_BUFFERED
			case strings.HasPrefix(path, "/streamed"):
				mode.RequestBodyMode = filterv3.ProcessingMode_STREAMED
			case strings.HasPrefix(path, "/inspect-response"):
				mode.ResponseBodyMode = filterv3.ProcessingMode_BUFFERED
			}
			resp.ModeOverride = mode
		case *extprocv3.ProcessingRequest_RequestBody:
			s.record(id, "request_body")
			if bytes.Contains(r.RequestBody.GetBody(), []byte("evil")) {
				time.Sleep(verdictDelay)
				resp = deny(typev3.StatusCode_Forbidden)
				break
			}
			resp.Response = &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{}}
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			s.record(id, "response_headers")
			resp.Response = &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{}}
		case *extprocv3.ProcessingRequest_ResponseBody:
			s.record(id, "response_body")
			if bytes.Contains(r.ResponseBody.GetBody(), []byte("SECRET")) {
				resp = deny(typev3.StatusCode_BadGateway)
				break
			}
			resp.Response = &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{}}
		default:
			log.Printf("unexpected message %T", r)
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

func main() {
	s := &server{seen: map[string][]string{}}
	g := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(g, s)

	tcp, err := net.Listen("tcp", ":9000")
	if err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(g.Serve(tcp)) }()

	const sock = "/sockets/extproc.sock"
	_ = os.Remove(sock)
	uds, err := net.Listen("unix", sock)
	if err != nil {
		log.Fatal(err)
	}
	// Experiment only: Envoy runs under a different user ID.
	if err := os.Chmod(sock, 0o666); err != nil {
		log.Fatal(err)
	}
	go func() { log.Fatal(g.Serve(uds)) }()

	http.HandleFunc("/seen", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(s.seen[r.URL.Query().Get("id")])
	})
	http.HandleFunc("/crash", func(http.ResponseWriter, *http.Request) { os.Exit(1) })
	log.Fatal(http.ListenAndServe(":9001", nil))
}
