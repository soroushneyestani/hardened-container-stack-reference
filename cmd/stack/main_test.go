package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParsePort(t *testing.T) {
	for _, test := range []struct {
		input, want string
	}{
		{"", "8080"},
		{"1024", "1024"},
		{"65535", "65535"},
		{"08080", "8080"},
		{"0", ""},
		{"1023", ""},
		{"65536", ""},
		{"abc", ""},
		{"-4096", ""},
		{" 8080", ""},
		{"0x2000", ""},
	} {
		t.Run(test.input, func(t *testing.T) {
			port, err := parsePort(test.input)
			if port != test.want || (test.want == "") != (err != nil) {
				t.Fatalf("parsePort(%q) = %q, %v", test.input, port, err)
			}
		})
	}
}

func TestHTTPContract(t *testing.T) {
	for _, test := range []struct {
		name, method, path, body, response string
		status                             int
	}{
		{"root", "GET", "/", "", "{\"service\":\"hardened-container-stack\",\"status\":\"ok\"}\n", http.StatusOK},
		{"readiness", "GET", "/healthz", "", "{\"status\":\"ready\"}\n", http.StatusOK},
		{"unknown path", "GET", "/unknown", "", "", http.StatusNotFound},
		{"unsupported method", "POST", "/healthz", "", "", http.StatusMethodNotAllowed},
		{"unexpected body", "GET", "/healthz", "data", "", http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, bytes.NewBufferString(test.body))
			recorder := httptest.NewRecorder()
			handleRequest(recorder, request)
			if recorder.Code != test.status {
				t.Errorf("status = %d, want %d", recorder.Code, test.status)
			}
			if test.status == http.StatusOK {
				if got := recorder.Header().Get("Content-Type"); got != "application/json" {
					t.Errorf("Content-Type = %q", got)
				}
				if got := recorder.Body.String(); got != test.response {
					t.Errorf("response = %q, want %q", got, test.response)
				}
			}
			if test.status == http.StatusMethodNotAllowed && recorder.Header().Get("Allow") != "GET" {
				t.Errorf("Allow = %q", recorder.Header().Get("Allow"))
			}
		})
	}
}

func TestHealthcheckContract(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"ready", readinessResponse, http.StatusOK},
		{"malformed readiness", "ready", http.StatusOK},
		{"incorrect readiness", "{\"status\":\"starting\"}\n", http.StatusOK},
		{"readiness with extra bytes", readinessResponse + "other data", http.StatusOK},
		{"not ready", readinessResponse, http.StatusServiceUnavailable},
		{"redirect", readinessResponse, http.StatusTemporaryRedirect},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/redirect" {
					_, _ = io.WriteString(writer, readinessResponse)
					return
				}
				if request.URL.Path != "/healthz" || request.Method != http.MethodGet {
					t.Errorf("healthcheck sent an unexpected request: %s %s", request.Method, request.URL.Path)
				}
				writer.Header().Set("Location", "/redirect")
				writer.WriteHeader(test.status)
				_, _ = io.WriteString(writer, test.body)
			}))
			defer server.Close()

			_, port, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			if err := checkHealth(port); (err == nil) != (test.name == "ready") {
				t.Fatalf("checkHealth() = %v", err)
			}
		})
	}
}

func TestHealthcheckTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		<-request.Context().Done()
	}))
	defer server.Close()

	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var timeout net.Error
	if err := checkHealth(port); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("checkHealth() = %v, want a timeout", err)
	}
}

func TestGracefulServiceShutdown(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	finished := make(chan error, 1)
	go func() { finished <- serve(ctx, listener, logger) }()
	if err := checkHealth(port); err != nil {
		t.Fatal(err)
	}
	stop()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down after cancellation")
	}
	decoder := json.NewDecoder(&logs)
	for _, want := range []string{"started", "stopping", "stopped"} {
		var entry struct {
			Event string
		}
		if err := decoder.Decode(&entry); err != nil {
			t.Fatal(err)
		}
		if entry.Event != want {
			t.Fatalf("shutdown log event = %q, want %q", entry.Event, want)
		}
	}
}
