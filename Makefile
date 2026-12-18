VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet
build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/socd-linux-amd64 ./cmd/socd

test:
	go test -race ./...

vet:
	go vet ./...
	test -z "$$(gofmt -l .)"
