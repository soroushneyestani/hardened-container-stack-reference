package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

const (
	serviceResponse   = "{\"service\":\"hardened-container-stack\",\"status\":\"ok\"}\n"
	readinessResponse = "{\"status\":\"ready\"}\n"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "stack: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "inspect" {
		evidence, err := inspectRuntime()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(evidence)
	}
	if len(args) != 0 && (len(args) != 1 || args[0] != "healthcheck") {
		return errors.New("usage: stack [healthcheck|inspect]")
	}

	port, err := parsePort(os.Getenv("PORT"))
	if err != nil {
		return err
	}
	if len(args) == 1 {
		return checkHealth(port)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	listener, err := net.Listen("tcp", ":"+port)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	return serve(ctx, listener, logger)
}

func parsePort(value string) (string, error) {
	if value == "" {
		return "8080", nil
	}
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port < 1024 {
		return "", errors.New("PORT must be a decimal integer from 1024 through 65535")
	}
	return strconv.FormatUint(port, 10), nil
}

func handleRequest(writer http.ResponseWriter, request *http.Request) {
	var response string
	switch request.URL.Path {
	case "/":
		response = serviceResponse
	case "/healthz":
		response = readinessResponse
	default:
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if request.ContentLength != 0 || len(request.TransferEncoding) != 0 {
		http.Error(writer, "request body must be empty", http.StatusBadRequest)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(writer, response)
}

func serve(ctx context.Context, listener net.Listener, logger *slog.Logger) error {
	server := &http.Server{
		Handler:           http.HandlerFunc(handleRequest),
		MaxHeaderBytes:    8192,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       3 * time.Second,
		WriteTimeout:      3 * time.Second,
		IdleTimeout:       10 * time.Second,
	}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	logger.Info("HTTP service started", "event", "started", "address", listener.Addr().String())

	select {
	case err := <-finished:
		return err
	case <-ctx.Done():
		logger.Info("HTTP service stopping", "event", "stopping")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return errors.Join(fmt.Errorf("graceful shutdown: %w", err), server.Close())
		}
		if err := <-finished; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		logger.Info("HTTP service stopped", "event", "stopped")
		return nil
	}
}

func checkHealth(port string) error {
	client := &http.Client{
		Timeout: 500 * time.Millisecond,
		Transport: &http.Transport{
			MaxResponseHeaderBytes: 8192,
			DisableKeepAlives:      true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("readiness returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 128))
	if err != nil {
		return err
	}
	if string(body) != readinessResponse {
		return errors.New("unexpected readiness response")
	}
	return nil
}
