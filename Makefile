# Pinned tool versions. CI uses the same ones (.github/workflows/ci.yml).
GOLANGCI_LINT_VERSION ?= v2.14.0
GOVULNCHECK_VERSION ?= v1.8.0

BINARY ?= bin/placet

.PHONY: all
all: check build

.PHONY: build
build:
	go build -o $(BINARY) ./cmd/placet

.PHONY: test
test:
	go test ./...

.PHONY: test-race
test-race:
	go test -race ./...

# Every fuzz test for FUZZTIME, one after the other. Their seeds run with the
# normal tests.
FUZZTIME ?= 30s
.PHONY: fuzz
fuzz:
	@git grep --untracked -oE '^func Fuzz[A-Za-z0-9_]+' -- '*_test.go' | while IFS=: read -r file func; do \
		echo "== $$(dirname $$file) $${func#func }"; \
		go test -run '^$$' -fuzz "^$${func#func }\$$" -fuzztime $(FUZZTIME) "./$$(dirname $$file)" || exit 1; \
	done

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

# Images pinned in tools/images/Dockerfile (kept current by Dependabot).
tool_image = $(shell awk '$$1 == "FROM" && $$4 == "$(1)" { print $$2 }' tools/images/Dockerfile)

# Workflow checks: actionlint (syntax, expressions, shellcheck) and zizmor
# (workflow security), offline.
# actionlint does not know the "$/" self-repository syntax for uses: yet
# (rhysd/actionlint#711); drop the -ignore once it does.
.PHONY: lint-actions
lint-actions:
	docker run --rm -v "$(CURDIR)":/repo -w /repo $(call tool_image,actionlint) -no-color \
		-ignore 'specifying action "\$$/[^"]*" in invalid format'
	docker run --rm -v "$(CURDIR)":/repo -w /repo $(call tool_image,zizmor) --offline .github/workflows receive cleanup setup

# Findings fail the target (--error). SEMGREP_ARGS adds options, for example
# --sarif-output=semgrep.sarif in CI. site/layouts is left out: the rules for
# HTML templates are made for Flask, Django and Mustache, and report every
# Hugo template variable, which Go's html/template escapes by context.
SEMGREP_ARGS ?=
.PHONY: semgrep
semgrep:
	docker run --rm -v "$(CURDIR)":/src -w /src $(call tool_image,semgrep) \
		semgrep scan --config p/security-audit --config p/secrets --config p/golang \
		--metrics=off --error --exclude=bin --exclude=dist --exclude=site/layouts $(SEMGREP_ARGS)

.PHONY: vuln
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

# The setup action (plain Node, no dependencies).
.PHONY: test-js
test-js:
	node --test setup/lib.test.js setup/install.test.js

# Releases (see tools/release): record the checksums of VERSION in
# setup/releases.json, built in the pinned Go image; commit, then tag that
# commit. release-check builds and compares without recording.
release_build = docker run --rm -v "$(CURDIR)":/src -w /src --user "$$(id -u):$$(id -g)" \
	-e HOME=/tmp -e GOCACHE=/tmp/go-cache -e GOMODCACHE=/tmp/go-mod \
	$(call tool_image,golang) go run ./tools/release -version "$(VERSION)" -out dist

.PHONY: release-record release-check
release-record:
	@test -n "$(VERSION)" || { echo "usage: make release-record VERSION=v0.1.0"; exit 1; }
	$(release_build) -record
release-check:
	@test -n "$(VERSION)" || { echo "usage: make release-check VERSION=v0.1.0"; exit 1; }
	$(release_build)

# The website (site/ and docs/), built into dist/site, then checked: every
# internal link and anchor must exist. The path under dist/site is the one of
# the base URL, so that absolute links resolve.
.PHONY: site
site:
	docker run --rm --user "$$(id -u):$$(id -g)" -v "$(CURDIR)":/project -w /project/site \
		-e HUGO_CACHEDIR=/tmp/hugo $(call tool_image,hugo) \
		build --noBuildLock --cleanDestinationDir --panicOnWarning -d /project/dist/site/placet
	docker run --rm -v "$(CURDIR)/dist/site":/site:ro $(call tool_image,lychee) \
		--offline --include-fragments --no-progress --root-dir /site --index-files index.html /site/placet

# Terminal recordings in docs/images (tools/demo/README.md). demo-image
# builds placet from this checkout into the recording image; recordings
# renders those that need no input; recording-deliver records a real
# delivery into delivery-test.yml and asks for your passphrase. DEMO_VERSION
# is the version placet shows in them; for a release, pass its version.
DEMO_VERSION ?= $(shell git describe --tags --always --dirty)

.PHONY: demo-image
demo-image:
	docker build -f tools/demo/Dockerfile -t placet-demo \
		--build-arg PLACET_VERSION=$(DEMO_VERSION) \
		--build-arg GOLANG_IMAGE=$(call tool_image,golang) \
		--build-arg VHS_IMAGE=$(call tool_image,vhs) \
		--build-arg PWDMGR_IMAGE=$(call tool_image,pwdmgr) .

.PHONY: recordings
recordings: demo-image
	docker run --rm -v "$(CURDIR)":/repo -w /repo placet-demo tools/demo/setup.tape

.PHONY: recording-deliver
recording-deliver: demo-image
	tools/demo/deliver.sh $(RUN)

.PHONY: check
check: fmt-check vet lint test test-js

.PHONY: clean
clean:
	rm -rf bin
