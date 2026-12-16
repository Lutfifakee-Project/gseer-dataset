# gseer-dataset — producer build targets (static binary, battery, vet).
GO ?= go

build:
	CGO_ENABLED=0 $(GO) build -ldflags "-s -w -X main.version=1.1.0 -X main.commit=$$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" -o gseer-dataset ./cmd/gseer-dataset

test:
	$(GO) test ./... -count=1

race:
	$(GO) test -race ./... -count=1

vet:
	$(GO) vet ./...

fmt:
	gofmt -l . && echo "gofmt clean"

battery: fmt vet test

.PHONY: build test race vet fmt battery
