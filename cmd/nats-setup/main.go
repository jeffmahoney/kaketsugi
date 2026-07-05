// kkt-nats-setup creates the required NATS JetStream streams and consumers
// for the Kaketsugi pipeline. Safe to run on every deployment (idempotent).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	kktnats "github.com/SUSE/kaketsugi/internal/nats"
)

// consumerDefs defines all pipeline stage consumers.
var consumerDefs = []kktnats.ConsumerConfig{
	{Name: "stage-triage", FilterSubject: "kkt.stage.monitor.cve.discovered", MaxAckPending: 100},
	{Name: "stage-fix-acquire", FilterSubject: "kkt.stage.triage.cve.triaged", MaxAckPending: 100},
	{Name: "stage-product-scan", FilterSubject: "kkt.stage.fix_acquisition.fix.acquired", MaxAckPending: 50},
	{Name: "stage-prereq", FilterSubject: "kkt.stage.product_scan.product.affected.>", MaxAckPending: 50},
	{Name: "stage-workspace", FilterSubject: "kkt.stage.prereq_analysis.prerequisites.resolved.>", MaxAckPending: 50},
	{Name: "stage-patch-apply", FilterSubject: "kkt.stage.workspace.workspace.ready.>", MaxAckPending: 20},
	{Name: "stage-equivalence", FilterSubject: "kkt.stage.patch_apply.patch.applied.>", MaxAckPending: 50},
	{Name: "stage-equivalence-reentry", FilterSubject: "kkt.stage.intervention.submitted.>", MaxAckPending: 20},
	{Name: "stage-review", FilterSubject: "kkt.stage.equivalence.equivalence.checked.>", MaxAckPending: 20},
	{Name: "stage-build", FilterSubject: "kkt.stage.review.review.passed.>", MaxAckPending: 10},
	{Name: "stage-test", FilterSubject: "kkt.stage.build.build.succeeded.>", MaxAckPending: 10},
	{Name: "stage-submit", FilterSubject: "kkt.stage.test.test.passed.>", MaxAckPending: 10},
	{Name: "orchestrator", FilterSubject: "kkt.stage.>", MaxAckPending: 500},
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	cfg := kktnats.DefaultConfig()
	cfg.URL = envOrDefault("NATS_URL", "nats://localhost:4222")

	replicas := 1
	if os.Getenv("KKT_ENV") == "production" {
		replicas = 3
	}
	cfg.Replicas = replicas

	logger.Info("connecting to NATS", "url", cfg.URL, "replicas", replicas)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := kktnats.Connect(cfg, logger)
	if err != nil {
		logger.Error("failed to connect", "error", err)
		os.Exit(1)
	}
	defer client.Close()

	// Create streams.
	logger.Info("creating streams")
	if err := client.EnsureStreams(ctx); err != nil {
		logger.Error("failed to create streams", "error", err)
		os.Exit(1)
	}

	// Create consumers.
	logger.Info("creating consumers", "count", len(consumerDefs))
	for _, def := range consumerDefs {
		if _, err := client.EnsureConsumer(ctx, def); err != nil {
			logger.Error("failed to create consumer", "name", def.Name, "error", err)
			os.Exit(1)
		}
	}

	fmt.Printf("\nNATS setup complete: %d consumers created on %d streams.\n",
		len(consumerDefs), 2)
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
