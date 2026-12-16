BINARY := pqc-chaos
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0-dev)
LDFLAGS := -s -w -X main.Version=$(VERSION)

.PHONY: build test vet lab-up lab-down clean

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/pqc-chaos

test:
	go test -race -v ./...

vet:
	go vet ./...

lab-up:
	docker compose -f lab/docker-compose.yml up -d --build

lab-down:
	docker compose -f lab/docker-compose.yml down

clean:
	rm -rf bin/ dist/
