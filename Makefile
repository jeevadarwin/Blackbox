.PHONY: all build test test-race vet clean testserver

BINARY=blackbox
TESTSERVER_BINARY=testserver

all: build

build:
	go build -trimpath -o $(BINARY) ./cmd/blackbox
	go build -trimpath -o $(TESTSERVER_BINARY) ./cmd/testserver

test:
	go test -v ./...

test-race:
	go test -race -v ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY) $(BINARY).exe $(TESTSERVER_BINARY) $(TESTSERVER_BINARY).exe *.json
