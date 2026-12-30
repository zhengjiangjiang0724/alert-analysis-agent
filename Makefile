# Alert Analysis Agent - Makefile
# Build and manage the alert-analysis-agent service

# Variables
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
BUILD_DATE ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
BINARY_NAME = alert-agent
DOCKER_IMAGE = alert-analysis-agent
DOCKER_TAG ?= latest

# Go build flags
LDFLAGS = -X main.version=$(VERSION) \
          -X main.commit=$(COMMIT) \
          -X main.buildDate=$(BUILD_DATE)

# Build output directory
BUILD_DIR = bin

.PHONY: build test lint fmt docker-build docker-push clean run analyze tidy help

help: ## Show this help message
	@echo "Usage: make [target]"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-20s %s\n", $$1, $$2}'

build: ## Build the binary with version/commit/date ldflags
	@mkdir -p $(BUILD_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/...

test: ## Run all tests with race detector
	go test -race -count=1 ./...

lint: ## Run golangci-lint
	golangci-lint run

fmt: ## Format code with gofmt (and goimports if installed)
	gofmt -w .
	@if command -v goimports >/dev/null 2>&1; then goimports -local github.com/zhengjiangjiang0724/alert-analysis-agent -w .; fi

docker-build: ## Build Docker image
	docker build -t $(DOCKER_IMAGE):$(DOCKER_TAG) \
		--build-arg VERSION=$(VERSION) \
		--build-arg COMMIT=$(COMMIT) \
		--build-arg BUILD_DATE=$(BUILD_DATE) \
		.

docker-push: ## Push Docker image to registry
	docker push $(DOCKER_IMAGE):$(DOCKER_TAG)

clean: ## Remove build artifacts
	rm -rf $(BUILD_DIR)/

run: build ## Run the serve command
	./$(BUILD_DIR)/$(BINARY_NAME) serve

analyze: build ## Run analyze with sample input
	./$(BUILD_DIR)/$(BINARY_NAME) analyze --file examples/sample-alert.json

tidy: ## Run go mod tidy
	go mod tidy
