VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build test check clean

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/artex-mcp .

test:
	go vet ./...
	go test -race -count=1 ./...

# Verify a live ARTEX: make check ARTEX_URL=... ARTEX_PASSWORD=...
check: build
	./bin/artex-mcp check

clean:
	rm -rf bin dist
