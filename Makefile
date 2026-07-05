.PHONY: all build test lint fmt vet clean docker-% help

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
REGISTRY ?= registry.suse.internal/kaketsugi
BINARIES := kkt api monitor triage fix-acquire product-scan prereq-analyze \
            workspace patch-apply equivalence review build test submit \
            nats-setup temporal-setup

all: fmt vet lint test build

## Build all binaries to bin/
build:
	@mkdir -p bin
	@for b in $(BINARIES); do \
		echo "Building $$b..."; \
		CGO_ENABLED=0 go build -ldflags="-s -w -X main.version=$(VERSION)" \
			-o bin/$$b ./cmd/$$b 2>/dev/null || \
		echo "  (skipped: no source yet)"; \
	done

## Build a single binary: make build-kkt, make build-api, etc.
build-%:
	@mkdir -p bin
	CGO_ENABLED=0 go build -ldflags="-s -w -X main.version=$(VERSION)" \
		-o bin/$* ./cmd/$*

## Run all tests
test:
	go test -race -count=1 ./...

## Run tests with coverage
test-cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

## Run linter
lint:
	golangci-lint run ./...

## Format code
fmt:
	gofmt -s -w .

## Run go vet
vet:
	go vet ./...

## Run govulncheck
vulncheck:
	govulncheck ./...

## Build container image for a service: make docker-api, make docker-monitor, etc.
docker-%:
	docker build --build-arg BINARY=$* --build-arg VERSION=$(VERSION) \
		-t $(REGISTRY)/$*:$(VERSION) \
		-t $(REGISTRY)/$*:latest .

## Build all container images
docker-all:
	@for b in $(BINARIES); do \
		echo "Building container for $$b..."; \
		$(MAKE) docker-$$b; \
	done

## Push all container images
push-all:
	@for b in $(BINARIES); do \
		docker push $(REGISTRY)/$$b:$(VERSION); \
		docker push $(REGISTRY)/$$b:latest; \
	done

## Clean build artifacts
clean:
	rm -rf bin/ coverage.out coverage.html

## Setup: register Temporal search attributes
temporal-setup: build-temporal-setup
	@echo "Registering Temporal search attributes..."
	./bin/temporal-setup

## Build the temporal-setup tool
build-temporal-setup:
	@mkdir -p bin
	CGO_ENABLED=0 go build -ldflags="-s -w" \
		-o bin/temporal-setup ./cmd/temporal-setup

## Print help
help:
	@echo "Kaketsugi (kkt) — CVE Backport Automation Pipeline"
	@echo ""
	@echo "Targets:"
	@grep -E '^## ' Makefile | sed 's/## /  /'
