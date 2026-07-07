package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"

	"github.com/SUSE/kaketsugi/internal/envelope"
	kktnats "github.com/SUSE/kaketsugi/internal/nats"
)

// Publisher is the interface the monitor uses to emit events.
// In production, this is backed by NATS JetStream. In debug mode,
// it writes JSON to stdout.
type Publisher interface {
	Publish(ctx context.Context, env *envelope.Envelope, priority envelope.Priority) error
	Close()
}

// natsPublisher wraps a kktnats.Client as a Publisher.
type natsPublisher struct {
	client *kktnats.Client
}

func newNATSPublisher(url string, logger *slog.Logger) (Publisher, error) {
	cfg := kktnats.DefaultConfig()
	cfg.URL = url
	client, err := kktnats.Connect(cfg, logger)
	if err != nil {
		return nil, err
	}
	return &natsPublisher{client: client}, nil
}

func (p *natsPublisher) Publish(ctx context.Context, env *envelope.Envelope, priority envelope.Priority) error {
	return p.client.Publish(ctx, env, priority)
}

func (p *natsPublisher) Close() {
	p.client.Close()
}

// debugPublisher writes envelopes as JSON to stdout.
type debugPublisher struct{}

func (p *debugPublisher) Publish(_ context.Context, env *envelope.Envelope, priority envelope.Priority) error {
	out := struct {
		Priority string             `json:"_priority"`
		Envelope *envelope.Envelope `json:"envelope"`
	}{
		Priority: string(priority),
		Envelope: env,
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	_, err = fmt.Fprintf(os.Stdout, "%s\n", data)
	return err
}

func (p *debugPublisher) Close() {}
