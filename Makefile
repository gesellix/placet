# Pinned tool versions. CI uses the same ones (.github/workflows/ci.yml).
GOLANGCI_LINT_VERSION ?= v2.14.0
GOVULNCHECK_VERSION ?= v1.8.0

BINARY ?= bin/release-it

.PHONY: all
all: check build

.PHONY: build
build:
	go build -o $(BINARY) ./cmd/release-it

.PHONY: test
test:
	go test ./...

.PHONY: test-race
test-race:
	go test -race ./...

.PHONY: vet
vet:
	go vet ./...

# Fails when gofmt would change a file, instead of changing it.
.PHONY: fmt-check
fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

.PHONY: fmt
fmt:
	gofmt -w .

# Runs golangci-lint in Docker, so the pinned version is used without
# installing it.
.PHONY: lint
lint:
	docker run --rm -v "$(CURDIR)":/w -w /w -e GOFLAGS=-buildvcs=false \
		golangci/golangci-lint:$(GOLANGCI_LINT_VERSION) golangci-lint run ./...

.PHONY: vuln
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

.PHONY: check
check: fmt-check vet lint test

.PHONY: clean
clean:
	rm -rf bin
