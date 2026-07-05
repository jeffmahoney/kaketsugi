// Package kktnats provides NATS JetStream helpers for the Kaketsugi pipeline.
// It handles stream/consumer creation, envelope-aware publishing and
// subscribing, and header propagation for observability.
package kktnats

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/SUSE/kaketsugi/internal/envelope"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// Config holds NATS connection and stream configuration.
type Config struct {
	// URL is the NATS server URL (e.g., "nats://localhost:4222").
	URL string

	// PipelineStream is the name of the main pipeline stream.
	// Default: "KKT_PIPELINE".
	PipelineStream string

	// AuditStream is the name of the audit log stream.
	// Default: "KKT_AUDIT".
	AuditStream string

	// Replicas is the number of stream replicas. Default: 1.
	Replicas int

	// MaxAge is the maximum age of messages in the pipeline stream.
	// Default: 30 days.
	MaxAge time.Duration

	// ConnectTimeout is the NATS connection timeout. Default: 10s.
	ConnectTimeout time.Duration

	// ReconnectWait is the wait time between reconnect attempts. Default: 2s.
	ReconnectWait time.Duration

	// MaxReconnects is the maximum number of reconnect attempts. Default: -1 (unlimited).
	MaxReconnects int
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		URL:            "nats://localhost:4222",
		PipelineStream: "KKT_PIPELINE",
		AuditStream:    "KKT_AUDIT",
		Replicas:       1,
		MaxAge:         30 * 24 * time.Hour,
		ConnectTimeout: 10 * time.Second,
		ReconnectWait:  2 * time.Second,
		MaxReconnects:  -1,
	}
}

// Client wraps a NATS connection and JetStream context for pipeline operations.
type Client struct {
	nc     *nats.Conn
	js     jetstream.JetStream
	config Config
	logger *slog.Logger
}

// Connect establishes a NATS connection and returns a Client.
func Connect(cfg Config, logger *slog.Logger) (*Client, error) {
	if logger == nil {
		logger = slog.Default()
	}

	opts := []nats.Option{
		nats.Timeout(cfg.ConnectTimeout),
		nats.ReconnectWait(cfg.ReconnectWait),
		nats.MaxReconnects(cfg.MaxReconnects),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			logger.Warn("NATS disconnected", "error", err)
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			logger.Info("NATS reconnected", "url", nc.ConnectedUrl())
		}),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) {
			logger.Error("NATS error", "error", err)
		}),
	}

	nc, err := nats.Connect(cfg.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("nats connect: %w", err)
	}

	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("jetstream new: %w", err)
	}

	return &Client{nc: nc, js: js, config: cfg, logger: logger}, nil
}

// Close closes the NATS connection.
func (c *Client) Close() {
	_ = c.nc.Drain()
}

// EnsureStreams creates the pipeline and audit streams if they don't exist.
// Safe to call on every startup.
func (c *Client) EnsureStreams(ctx context.Context) error {
	// Pipeline stream — captures all non-audit pipeline events.
	_, err := c.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:       c.config.PipelineStream,
		Subjects:   []string{"kkt.stage.>"},
		Storage:    jetstream.FileStorage,
		Retention:  jetstream.LimitsPolicy,
		MaxAge:     c.config.MaxAge,
		Replicas:   c.config.Replicas,
		Discard:    jetstream.DiscardOld,
		Duplicates: 2 * time.Minute,
	})
	if err != nil {
		return fmt.Errorf("create pipeline stream: %w", err)
	}
	c.logger.Info("pipeline stream ready", "name", c.config.PipelineStream)

	// Audit stream (unlimited retention, separate subject namespace).
	_, err = c.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:      c.config.AuditStream,
		Subjects:  []string{"kkt.audit.>"},
		Storage:   jetstream.FileStorage,
		Retention: jetstream.LimitsPolicy,
		MaxAge:    0, // Unlimited.
		Replicas:  c.config.Replicas,
		Discard:   jetstream.DiscardOld,
	})
	if err != nil {
		return fmt.Errorf("create audit stream: %w", err)
	}
	c.logger.Info("audit stream ready", "name", c.config.AuditStream)

	return nil
}

// subjectFor constructs a NATS subject from an envelope.
// Pre-fan-out events (no product/package): kkt.{stage}.{event_type}
// Post-fan-out events: kkt.{stage}.{event_type}.{product}.{package}
func subjectFor(env *envelope.Envelope) string {
	base := fmt.Sprintf("kkt.stage.%s.%s", env.Stage, env.EventType)

	// Parse work item ID to extract product and package.
	parts := strings.SplitN(env.WorkItemID, ":", 3)
	if len(parts) == 3 && parts[1] != "_" && parts[2] != "_" {
		return fmt.Sprintf("%s.%s.%s", base, parts[1], parts[2])
	}
	return base
}

// headersFor constructs NATS headers for observability and deduplication.
func headersFor(env *envelope.Envelope, priority envelope.Priority) nats.Header {
	h := nats.Header{}
	msgID := fmt.Sprintf("%s:%s:%s:%d", env.TraceID, env.Stage, env.EventType, env.Timestamp.UnixNano())
	h.Set("Nats-Msg-Id", msgID)
	h.Set("KKT-Trace-Id", env.TraceID)
	h.Set("KKT-Priority", string(priority))
	h.Set("KKT-Schema-Version", envelope.SchemaVersion)
	return h
}

// Publish serializes an envelope and publishes it to the appropriate subject.
func (c *Client) Publish(ctx context.Context, env *envelope.Envelope, priority envelope.Priority) error {
	if err := env.Validate(); err != nil {
		return fmt.Errorf("envelope validation: %w", err)
	}

	data, err := env.Marshal()
	if err != nil {
		return fmt.Errorf("marshal envelope: %w", err)
	}

	subject := subjectFor(env)
	msg := &nats.Msg{
		Subject: subject,
		Data:    data,
		Header:  headersFor(env, priority),
	}

	_, err = c.js.PublishMsg(ctx, msg)
	if err != nil {
		return fmt.Errorf("publish to %s: %w", subject, err)
	}

	c.logger.Debug("published", "subject", subject, "trace_id", env.TraceID, "event", env.EventType)
	return nil
}

// PublishAudit publishes an audit event to the audit stream.
func (c *Client) PublishAudit(ctx context.Context, event *AuditEvent) error {
	data, err := event.Marshal()
	if err != nil {
		return fmt.Errorf("marshal audit event: %w", err)
	}

	subject := fmt.Sprintf("kkt.audit.%s.%s", event.Stage, event.Action)
	_, err = c.js.Publish(ctx, subject, data)
	if err != nil {
		return fmt.Errorf("publish audit to %s: %w", subject, err)
	}
	return nil
}

// ConsumerConfig configures a stage consumer.
type ConsumerConfig struct {
	// Name is the durable consumer name (e.g., "stage-triage").
	Name string

	// FilterSubject is the NATS subject filter (e.g., "kkt.monitor.cve.discovered").
	FilterSubject string

	// MaxAckPending limits concurrent in-flight messages.
	MaxAckPending int

	// AckWait is the time to wait for an ack before redelivery.
	AckWait time.Duration
}

// EnsureConsumer creates or updates a durable pull consumer.
func (c *Client) EnsureConsumer(ctx context.Context, cfg ConsumerConfig) (jetstream.Consumer, error) {
	if cfg.MaxAckPending == 0 {
		cfg.MaxAckPending = 50
	}
	if cfg.AckWait == 0 {
		cfg.AckWait = 30 * time.Second
	}

	cons, err := c.js.CreateOrUpdateConsumer(ctx, c.config.PipelineStream, jetstream.ConsumerConfig{
		Name:          cfg.Name,
		Durable:       cfg.Name,
		FilterSubject: cfg.FilterSubject,
		DeliverPolicy: jetstream.DeliverAllPolicy,
		AckPolicy:     jetstream.AckExplicitPolicy,
		MaxAckPending: cfg.MaxAckPending,
		AckWait:       cfg.AckWait,
	})
	if err != nil {
		return nil, fmt.Errorf("create consumer %s: %w", cfg.Name, err)
	}

	c.logger.Info("consumer ready", "name", cfg.Name, "filter", cfg.FilterSubject)
	return cons, nil
}

// MessageHandler processes a single envelope. Return nil to ack, or an error
// to nak (triggering redelivery).
type MessageHandler func(ctx context.Context, env *envelope.Envelope) error

// Consume starts pulling messages from a consumer and dispatching them to
// the handler. It blocks until the context is cancelled. Messages are
// processed one at a time per call; for concurrency, call Consume from
// multiple goroutines or use ConsumeN.
func (c *Client) Consume(ctx context.Context, consumer jetstream.Consumer, handler MessageHandler) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		msgs, err := consumer.Fetch(1, jetstream.FetchMaxWait(5*time.Second))
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			c.logger.Warn("fetch error", "error", err)
			continue
		}

		for msg := range msgs.Messages() {
			env, err := envelope.Unmarshal(msg.Data())
			if err != nil {
				c.logger.Error("unmarshal failed, sending to DLQ", "error", err)
				_ = msg.Term()
				continue
			}

			if err := handler(ctx, env); err != nil {
				c.logger.Error("handler failed", "error", err, "trace_id", env.TraceID)
				_ = msg.Nak()
				continue
			}

			_ = msg.Ack()
		}

		if err := msgs.Error(); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Timeout is normal for pull consumers.
			continue
		}
	}
}
