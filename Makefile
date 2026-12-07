# burrow — build/test/lint helpers (module `burrow`, go 1.27).
# Layout: `cmd/burrow` is the CLI; the library packages live under pkg/
# (pkg/expand, pkg/otp, pkg/tunnel, pkg/seedlayer, pkg/etsi, ...) and are
# stdlib-only; `cmd/burrow` uses Cobra (a deliberate CLI-only dependency
# exception).
#
#   make test     go test -race ./...
#   make vet      go vet ./...
#   make fmt-check gofmt -l . (exit 1 on drift; nothing is written)
#   make fmt      gofmt -w . (write in place; the fix, not the gate)
#   make fuzz     go test -fuzz=FuzzExpand -fuzztime=10s ./pkg/expand
#                 go test -fuzz=FuzzPacketRoute -fuzztime=10s ./pkg/packet
#                 go test -fuzz=FuzzTunnelRoundTrip -fuzztime=10s ./pkg/tunnel
#                 go test -fuzz=FuzzControlFrame -fuzztime=10s ./pkg/tunnel
#                 go test -fuzz=FuzzConf -fuzztime=10s ./internal/conf
#                 go test -fuzz=FuzzHybridSeed -fuzztime=10s ./pkg/seedlayer
#                 go test -fuzz=FuzzNetinfoRecord -fuzztime=10s ./internal/runner
#                 go test -fuzz=FuzzKeyRing -fuzztime=10s ./pkg/auth
#                 go test -fuzz=FuzzETSIKeyResponse -fuzztime=10s ./pkg/etsi
#                 Every target seeds from its committed corpus under
#                 testdata/fuzz/<Target>/, so runs deepen the
#                 same corpus instead of starting cold.
#   make build    go build with the version/commit stamp (see below) into
#                 ./burrow. `burrow --version` and the daemon startup lines
#                 carry exactly this stamp.
#   make dist     the same stamped build, cross-compiled into dist/.
#   make lint     staticcheck ./... + golangci-lint run ./...
#                 The same command list CI runs, so the orchestrator gate and
#                 CI cannot drift apart: the documented
#                 "staticcheck + golangci clean" half of the gate once existed only
#                 as a manual act, ran nowhere automatically, and was already
#                 false at HEAD.
#   make fips     GODEBUG=fips140=only go test -race ./pkg/tunnel/ ./pkg/auth/ ./pkg/expand/
#                 The aesgcm policy must stay operable in FIPS 140-only mode:
#                 this target is the gate that keeps the arbitrary-IV GCM
#                 construction (cipher.NewGCM, refused in that mode) from
#                 coming back, and keeps the suite's seeds inside what the
#                 FIPS 140 policy accepts.
#   make all      vet test fmt (in order)
#   make cross    cross-compile/vet matrix: the Windows CLI
#                 targets (386/amd64/arm64; windows/arm is not a Go platform)
#                 and the Linux ABI targets whose byte order or ioctl ABI
#                 differs from the fleet default (ppc64le, s390x, mips64le) plus the
#                 32-bit arm/386 alignment targets.
#   make wire-freeze
#                 wire freeze: fails if any pkg/ wire package changed under the
#                 given BASE (required; no branch-base default is implemented);
#                 only docs may ride a phase. The gate runs against the
#                 published mirror's CI context, where BASE names the phase
#                 base and the diff is cut from it.
#
# `go` / `gofmt` are assumed on PATH. Only the Cobra dependency is external.

.PHONY: all build dist test vet fmt fmt-check fuzz cross lint fips wire-freeze

all: vet test fmt-check

# Build identity. VERSION is the git description (tag, or short commit with
# -dirty when the tree has uncommitted changes); COMMIT is the short commit
# sha. Both land in the binary through main.version / main.commit, so an
# operator can answer "which build is this" from `burrow --version` or the
# daemon startup line. A build made outside a git checkout (or a bare
# `go build`) reports version=dev with no commit — the honest answer for a
# build that cannot name its source. -trimpath keeps the recorded file paths
# build-machine independent.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT)

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o burrow ./cmd/burrow

dist:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/burrow-$(VERSION)-linux-amd64 ./cmd/burrow
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/burrow-$(VERSION)-linux-arm64 ./cmd/burrow
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/burrow-$(VERSION)-windows-amd64.exe ./cmd/burrow

test: traceability
	go test -race ./...

# traceability re-resolves every file and test citation in the review matrix
# against the live tree, so the evidence links cannot rot silently. The matrix
# itself lives in the adjacent spec vault, which the published module mirror
# does not carry; there the check skips with an explicit line instead of
# pretending it ran.
traceability:
	@if [ -f ../burrow-specs/TRACEABILITY.md ]; then ./scripts/traceability-check.py; else echo "traceability-check: skipped (no adjacent burrow-specs vault)"; fi

vet:
	go vet ./...

# lint is the gate's static half, in one place so CI and the orchestrator
# gate run literally the same command: golangci-lint, with staticcheck
# enabled inside it per .golangci.yml (the standalone staticcheck binary was
# removed from the gate; ci.yml carries the version pin).
lint:
	golangci-lint run ./...

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt: unformatted files:"; echo "$$out"; exit 1; fi; echo "gofmt: clean"

fmt:
	gofmt -w .

# fips runs the tunnel, auth and expand suites in FIPS 140-only mode, the
# strictest posture the Go module supports. The data cipher is the production
# control under test: cipher.NewGCM (explicit caller-supplied IV) is refused
# outright in this mode, so a revert fails the aesgcm suites here, not just a
# compliance check. auth and expand are fips-neutral today (Ed25519/HKDF/HMAC
# are all FIPS-approved), but running them here locks the posture: a future
# non-approved primitive in either package fails this gate, not just a
# compliance review.
fips:
	GODEBUG=fips140=only go test -race ./pkg/tunnel/ ./pkg/auth/ ./pkg/expand/

fuzz:
	go test -fuzz=FuzzExpand -fuzztime=10s ./pkg/expand
	go test -fuzz=FuzzPacketRoute -fuzztime=10s ./pkg/packet
	go test -fuzz=FuzzTunnelRoundTrip -fuzztime=10s ./pkg/tunnel
	go test -fuzz=FuzzControlFrame -fuzztime=10s ./pkg/tunnel
	go test -fuzz=FuzzConf -fuzztime=10s ./internal/conf
	go test -fuzz=FuzzHybridSeed -fuzztime=10s ./pkg/seedlayer
	go test -fuzz=FuzzNetinfoRecord -fuzztime=10s ./internal/runner
	go test -fuzz=FuzzKeyRing -fuzztime=10s ./pkg/auth
	go test -fuzz=FuzzETSIKeyResponse -fuzztime=10s ./pkg/etsi

# Portability matrix. `go build` proves the shipped CLI compiles
# per target; `go vet` additionally type-checks the test files, which is how
# a unix-only test symbol sneaking back into a Windows build gets caught.
# GOOS=windows GOARCH=arm does not exist as a Go platform (Windows on 32-bit
# ARM was never a supported port), so the arm column here is windows/arm64
# plus the Linux arm build that the 32-bit alignment work covers.
WIRE_PKGS := pkg/tunnel pkg/auth pkg/packet pkg/seedlayer pkg/tun pkg/otp pkg/etsi pkg/expand

wire-freeze:
	@base=$${BASE:?usage: make wire-freeze BASE=<phase-base>}; \
	just=""; for f in $${JUSTIFIED:-}; do just="$$just -e $$f"; done; \
	out="$$(git diff --name-only $$base..HEAD -- $(WIRE_PKGS) | { if [ -n "$$just" ]; then eval grep -vxF $$just; else cat; fi; } || true)"; \
	if [ -n "$$out" ]; then \
	  echo "wire freeze violated: wire packages touched under $$base..HEAD:"; \
	  echo "$$out"; \
	  echo "justify any intentional wire change in the phase spec; otherwise revert"; \
	  exit 1; \
	fi; \
	echo "wire freeze: clean"

cross: traceability
	GOOS=windows GOARCH=386 go build ./...
	GOOS=windows GOARCH=386 go vet ./...
	GOOS=windows GOARCH=amd64 go build ./...
	GOOS=windows GOARCH=amd64 go vet ./...
	GOOS=windows GOARCH=arm64 go build ./...
	GOOS=linux GOARCH=ppc64le go build ./...
	GOOS=linux GOARCH=s390x go build ./...
	GOOS=linux GOARCH=mips64le go build ./...
	GOOS=linux GOARCH=arm go build ./...
	GOOS=linux GOARCH=386 go build ./...
