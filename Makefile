# Development targets. `make help` lists them.

GOBIN := $(shell go env GOPATH)/bin
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: help test smoke lint fmt build tools golden

help: ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

test: ## unit tests (no network, no root)
	go test ./...

smoke: ## end-to-end in a throwaway container (docker; isolated netns)
	./test/smoke.sh

lint: ## gofmt check + go vet (host and linux) + golangci-lint
	@fmtout=$$(gofmt -l .); if [ -n "$$fmtout" ]; then echo "gofmt needed:"; echo "$$fmtout"; exit 1; fi
	go vet ./...
	GOOS=linux go vet ./...
	$(GOBIN)/golangci-lint run ./...

fmt: ## format everything
	gofmt -w .

golden: ## regenerate golden files after a Flowseal bump; review the diff
	go test ./internal/strategy ./internal/firewall -update

build: ## static linux binaries into bin/
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags '$(LDFLAGS)' -o bin/zapret-linux-amd64 ./cmd/zapret
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags '$(LDFLAGS)' -o bin/zapret-linux-arm64 ./cmd/zapret

tools: ## install dev tools into GOPATH/bin
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
