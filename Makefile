# Go build and checks for wrt-priority v2. See AGENTS.md "Go Development".
GO        ?= go
VERSION   := $(shell git describe --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)
MAX_BYTES := 10485760
BINS      := dist/wrt-priority-linux-mipsle dist/wrt-priority-linux-arm64
DEVBINS   := dist/wrt-priority-dev-linux-mipsle dist/wrt-priority-dev-linux-arm64

.PHONY: fmt-check vet test race build build-dev size-check check dist

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

build:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/wrt-priority-linux-mipsle ./cmd/wrt-priority
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/wrt-priority-linux-arm64 ./cmd/wrt-priority

# Debug commands live behind the dev tag; the production binary never links them.
build-dev:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat $(GO) build -tags dev -trimpath -ldflags "$(LDFLAGS)" -o dist/wrt-priority-dev-linux-mipsle ./cmd/wrt-priority
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -tags dev -trimpath -ldflags "$(LDFLAGS)" -o dist/wrt-priority-dev-linux-arm64 ./cmd/wrt-priority

size-check:
	@fail=0; for f in $(BINS); do \
	  s=$$(wc -c < $$f | tr -d ' '); echo "$$f: $$s bytes"; \
	  if [ $$s -gt $(MAX_BYTES) ]; then echo "  over budget ($(MAX_BYTES))"; fail=1; fi; \
	done; exit $$fail

check: fmt-check vet test build size-check

# Release artifacts: production binaries plus dist/SHA256SUMS (record the sums in
# routers/<id>/current/state.yaml at install time; binaries stay out of git).
dist: build
	@cd dist && if command -v sha256sum >/dev/null 2>&1; then h="sha256sum"; else h="shasum -a 256"; fi; \
	  $$h $(notdir $(BINS)) > SHA256SUMS && cat SHA256SUMS
	@echo "version: $(VERSION)"
