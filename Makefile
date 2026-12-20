VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

AGENT_TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: build agent test vet
build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/socd-linux-amd64 ./cmd/socd

# socd-agent for every platform: bin/socd-agent-<os>-<arch>[.exe]
agent:
	@for t in $(AGENT_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		echo "bin/socd-agent-$$os-$$arch$$ext"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags '$(LDFLAGS)' \
			-o bin/socd-agent-$$os-$$arch$$ext ./cmd/socd-agent || exit 1; \
	done

test:
	go test -race ./...

vet:
	go vet ./...
	GOOS=windows go vet ./cmd/socd-agent ./internal/agent
	GOOS=darwin go vet ./cmd/socd-agent ./internal/agent
	test -z "$$(gofmt -l .)"
