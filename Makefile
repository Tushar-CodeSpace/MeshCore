.PHONY: help fmt test vet build

help:
	@printf '%s\n' 'MeshCore development targets:' '  fmt    Format Go code' '  test   Run Go tests' '  vet    Run go vet' '  build  Build the Linux agent'

fmt:
	gofmt -w ./cmd ./internal

test:
	go test ./...

vet:
	go vet ./...

build:
	mkdir -p bin
	go build -o bin/meshcore-agent ./cmd/meshcore-agent
