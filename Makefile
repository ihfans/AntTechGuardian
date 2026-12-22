# SPDX-License-Identifier: AGPL-3.0-or-later

GO        ?= go
BIN_DIR   ?= bin
PKG       := github.com/ihfans/AntTechGuardian
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
COMMIT    ?= $(shell git rev-parse --verify -q HEAD 2>/dev/null)
DATE      ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS   := -s -w \
	-X $(PKG)/internal/buildinfo.version=$(VERSION) \
	-X $(PKG)/internal/buildinfo.commit=$(COMMIT) \
	-X $(PKG)/internal/buildinfo.date=$(DATE)
FUZZTIME  ?= 10s

export CGO_ENABLED := 0

.PHONY: all build test test-short lint fuzz generate tidy clean help

all: build test lint ## Build, test and lint

build: ## Build antguard into ./bin
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN_DIR)/ ./cmd/...

test: ## Run all tests with the race detector
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

test-short: ## Run tests without the race detector
	$(GO) test -count=1 ./...

lint: ## Run golangci-lint and repository checks
	golangci-lint run ./...
	./scripts/check-spdx.sh

fuzz: ## Run every fuzz target for FUZZTIME (default 10s)
	FUZZTIME=$(FUZZTIME) ./scripts/fuzz.sh

generate: ## Run go generate
	$(GO) generate ./...

tidy: ## Tidy go.mod and go.sum
	$(GO) mod tidy

clean: ## Remove build output
	rm -rf $(BIN_DIR) dist coverage.out

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'
