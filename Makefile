BINARY     = infrafence-agent
BUILD_DIR  = build
CMD_PATH   = ./cmd/infrafence-agent
VERSION    = 1.0.11
LDFLAGS    = -ldflags "-s -w -X main.version=$(VERSION)"
# The frozen Go Cryptographic Module (CMVP certificate #5581) the release
# builds use; FIPS mode itself stays off unless GODEBUG=fips140=on
# (cmd/infrafence-agent/fips.go). GOFIPS140=off builds with the toolchain's.
# Go 1.27.5 or later builds the validated snapshot (v1.26.0-cd900eea).
GOFIPS140 ?= v1.26.0

.PHONY: all build build-linux tidy test clean

all: build

## build: compile for the current platform
build:
	GOFIPS140=$(GOFIPS140) go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) $(CMD_PATH)

## build-linux: cross-compile for Linux amd64 (for deployment)
build-linux:
	GOFIPS140=$(GOFIPS140) GOOS=linux GOARCH=amd64 go build $(LDFLAGS) \
		-o $(BUILD_DIR)/$(BINARY)-linux-amd64 $(CMD_PATH)

## build-linux-arm: cross-compile for Linux arm64
build-linux-arm:
	GOFIPS140=$(GOFIPS140) GOOS=linux GOARCH=arm64 go build $(LDFLAGS) \
		-o $(BUILD_DIR)/$(BINARY)-linux-arm64 $(CMD_PATH)

## tidy: download deps and tidy go.mod
tidy:
	go mod tidy

## test: run all tests
test:
	go test ./...

## clean: remove build artifacts
clean:
	rm -rf $(BUILD_DIR)

## install: install to /usr/local/bin (requires root)
install: build-linux
	install -m 0755 $(BUILD_DIR)/$(BINARY)-linux-amd64 /usr/local/bin/$(BINARY)

help:
	@grep -E '^## ' Makefile | sed 's/## //'
