// Testing helpers for the kktnats package. These provide an embedded NATS
// JetStream server for use in Go tests. No external NATS server is required.
//
// Usage:
//
//	func TestSomething(t *testing.T) {
//	    _, client := kktnats.StartTestServer(t)
//	    // client is a connected *kktnats.Client with streams ready.
//	    // Use it exactly like production code.
//	}
package kktnats

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/SUSE/kaketsugi/internal/envelope"
	natsserver "github.com/nats-io/nats-server/v2/server"
)

// StartTestServer starts an embedded NATS server with JetStream enabled,
// connects a Client, and creates the pipeline and audit streams. The server
// runs in-process and requires no external dependencies.
//
// The returned server and client are fully functional — tests use the same
// Client methods (Publish, Consume, EnsureConsumer, etc.) as production code.
// Both are cleaned up automatically when the test ends.
func StartTestServer(t *testing.T) (*natsserver.Server, *Client) {
	t.Helper()

	opts := &natsserver.Options{
		Host:      "127.0.0.1",
		Port:      -1, // Random available port.
		NoLog:     true,
		NoSigs:    true,
		JetStream: true,
		StoreDir:  t.TempDir(),
	}

	srv, err := natsserver.NewServer(opts)
	if err != nil {
		t.Fatalf("start embedded NATS server: %v", err)
	}

	srv.Start()

	if !srv.ReadyForConnections(5 * time.Second) {
		t.Fatal("embedded NATS server not ready after 5s")
	}

	cfg := DefaultConfig()
	cfg.URL = srv.ClientURL()
	cfg.Replicas = 1

	logger := slog.New(slog.NewTextHandler(newTestLogWriter(t), &slog.HandlerOptions{
		Level: slog.LevelWarn,
	}))

	client, err := Connect(cfg, logger)
	if err != nil {
		srv.Shutdown()
		t.Fatalf("connect to embedded NATS: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.EnsureStreams(ctx); err != nil {
		client.Close()
		srv.Shutdown()
		t.Fatalf("create streams: %v", err)
	}

	t.Cleanup(func() {
		client.Close()
		srv.Shutdown()
	})

	return srv, client
}

// testLogWriter adapts slog output to t.Log so log output is captured
// by the test runner and only shown on failure. Guards against writes
// after the test goroutine has completed (e.g., async NATS disconnect).
type testLogWriter struct {
	t    *testing.T
	done chan struct{}
}

func newTestLogWriter(t *testing.T) *testLogWriter {
	w := &testLogWriter{t: t, done: make(chan struct{})}
	t.Cleanup(func() { close(w.done) })
	return w
}

func (w *testLogWriter) Write(p []byte) (n int, err error) {
	select {
	case <-w.done:
		// Test already finished; discard to avoid panic.
		return len(p), nil
	default:
		w.t.Log(string(p))
		return len(p), nil
	}
}

// PublishTestEnvelope creates, validates, and publishes an envelope in one
// call. Fails the test on error.
func PublishTestEnvelope(t *testing.T, client *Client, env *envelope.Envelope, priority envelope.Priority) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Publish(ctx, env, priority); err != nil {
		t.Fatalf("publish test envelope: %v", err)
	}
}

// WaitForMessage waits up to the given duration for a message on the
// specified consumer. Returns the envelope or fails the test on timeout.
func WaitForMessage(t *testing.T, client *Client, consumerName, filterSubject string, timeout time.Duration) *envelope.Envelope {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	consumer, err := client.EnsureConsumer(ctx, ConsumerConfig{
		Name:          consumerName,
		FilterSubject: filterSubject,
		MaxAckPending: 1,
	})
	if err != nil {
		t.Fatalf("create test consumer %s: %v", consumerName, err)
	}

	var result *envelope.Envelope
	err = client.Consume(ctx, consumer, func(_ context.Context, env *envelope.Envelope) error {
		result = env
		cancel() // Stop consuming after first message.
		return nil
	})
	// Consume returns ctx.Err() on cancellation, which is expected here.
	_ = err

	if result == nil {
		t.Fatalf("no message received on %s within %v", filterSubject, timeout)
	}
	return result
}
