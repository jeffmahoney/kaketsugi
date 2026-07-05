// kkt-temporal-setup registers Temporal search attributes required by the
// Kaketsugi pipeline. Safe to run on every deployment (idempotent).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"go.temporal.io/api/enums/v1"
	"go.temporal.io/api/operatorservice/v1"
	"go.temporal.io/sdk/client"
)

// searchAttributes defines the search attributes used by kkt workflows.
// These enable querying across all active workflows for dashboards,
// the kkt CLI, and operational tooling.
var searchAttributes = map[string]enums.IndexedValueType{
	"KktCveId":        enums.INDEXED_VALUE_TYPE_TEXT,
	"KktProduct":      enums.INDEXED_VALUE_TYPE_TEXT,
	"KktPackage":      enums.INDEXED_VALUE_TYPE_TEXT,
	"KktPriority":     enums.INDEXED_VALUE_TYPE_TEXT,
	"KktCurrentStage": enums.INDEXED_VALUE_TYPE_TEXT,
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	hostPort := envOrDefault("TEMPORAL_HOST_PORT", "localhost:7233")
	namespace := envOrDefault("TEMPORAL_NAMESPACE", "default")

	logger.Info("connecting to Temporal",
		"host_port", hostPort,
		"namespace", namespace,
	)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	c, err := client.Dial(client.Options{
		HostPort:  hostPort,
		Namespace: namespace,
	})
	if err != nil {
		logger.Error("failed to connect to Temporal", "error", err)
		os.Exit(1)
	}
	defer c.Close()

	// Fetch existing search attributes to determine which need registration.
	resp, err := c.OperatorService().ListSearchAttributes(ctx,
		&operatorservice.ListSearchAttributesRequest{
			Namespace: namespace,
		},
	)
	if err != nil {
		logger.Error("failed to list search attributes", "error", err)
		os.Exit(1)
	}

	existing := resp.GetCustomAttributes()
	toAdd := make(map[string]enums.IndexedValueType)
	for name, typ := range searchAttributes {
		if _, ok := existing[name]; ok {
			logger.Info("search attribute already exists, skipping",
				"name", name,
			)
			continue
		}
		toAdd[name] = typ
	}

	if len(toAdd) == 0 {
		fmt.Println("All search attributes already registered.")
		return
	}

	logger.Info("registering search attributes", "count", len(toAdd))
	_, err = c.OperatorService().AddSearchAttributes(ctx,
		&operatorservice.AddSearchAttributesRequest{
			SearchAttributes: toAdd,
			Namespace:        namespace,
		},
	)
	if err != nil {
		logger.Error("failed to register search attributes", "error", err)
		os.Exit(1)
	}

	for name := range toAdd {
		logger.Info("registered", "name", name)
	}
	fmt.Printf("\nTemporal setup complete: %d search attribute(s) registered.\n",
		len(toAdd))
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
