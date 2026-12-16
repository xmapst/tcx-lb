GO ?= go

.PHONY: all generate build clean

all: build

generate:
	$(GO) generate ./internal/daemon

build: generate
	$(GO) build -trimpath -ldflags "-w -s" -o bin/xvs ./cmd

clean:
	rm -f bin/xvs internal/daemon/bpf_*.go internal/daemon/bpf_*.o

.PHONY: test test-kernel
test:
	$(GO) test ./...

test-kernel: generate
	@set -eu; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	$(GO) test -c -o "$$dir/kernel.test" ./internal/daemon; \
	sh tests/kernel.sh "$$dir/kernel.test"

.PHONY: test-network
test-network: generate
	@set -eu; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	$(GO) build -o "$$dir/xvs" ./cmd; \
	python3 tests/network.py "$$dir/xvs"
