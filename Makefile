.PHONY: all build build-ui build-go build-desktop test test-race clean

CLI_BINARY := bin/auditcode
DESKTOP_BINARY := bin/AuditCode-Desktop

all: build

build-ui:
	npm --prefix web install
	npm --prefix web run build

build-go:
	mkdir -p bin
	go build -trimpath -ldflags "-s -w" -o $(CLI_BINARY) ./cmd/auditcode

build-desktop:
	mkdir -p bin
	go build -tags production -trimpath -ldflags "-s -w" -o $(DESKTOP_BINARY) ./cmd/auditcode-desktop

build: build-ui build-go build-desktop

test:
	go test -count=1 -v ./...

test-race:
	go test -race -count=1 -v ./...

clean:
	rm -rf bin
