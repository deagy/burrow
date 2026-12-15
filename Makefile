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
#                 go test -fuzz=FuzzEspDrainClassifier -fuzztime=10s ./internal/runner
#                 go test -fuzz=FuzzKeyRing$ -fuzztime=10s ./pkg/auth
#                 go test -fuzz=FuzzKeyRingV2 -fuzztime=10s ./pkg/auth
#                 go test -fuzz=FuzzWireV4 -fuzztime=10s ./pkg/auth
#                 go test -fuzz=FuzzV4QKDWire -fuzztime=10s ./pkg/auth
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
#   make fips     GOFIPS140=$(FIPS_MODULE) GODEBUG=fips140=only go test -race
#                 ./pkg/tunnel/ ./pkg/auth/ ./pkg/expand/ ./pkg/etsi/
#                 ./pkg/seedlayer/ ./internal/runner/ ./cmd/burrow/
#                 The aesgcm policy must stay operable in FIPS 140-only mode:
#                 this target is the gate that keeps the arbitrary-IV GCM
#                 construction (cipher.NewGCM, refused in that mode) from
#                 coming back, and keeps the suite's seeds inside what the
#                 FIPS 140 policy accepts. GOFIPS140 is not decoration:
#                 enforcement selects no module, and the module the flag lands
#                 on without it is the latest one, which is not a validated one.
#   make fips-artifact
#                 build ./cmd/burrow with GOFIPS140=$(FIPS_MODULE) and read the
#                 settings the toolchain recorded inside the artifact, so a
#                 binary that only claims the posture in prose fails here.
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

.PHONY: all build dist test vet fmt fmt-check fuzz cross lint fips fips-artifact wire-freeze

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

# FIPS_MODULE names the Go FIPS 140 module the compliance posture runs in. It is
# the build side's only copy of that version; pkg/auth asserts the same value
# from the runtime and from the recorded build settings as a second, independent
# witness, so a build that drops the pin disagrees with one of the two.
# FIPS_TAG is the build tag that module's snapshot is compiled under.
FIPS_MODULE ?= v1.26.0
FIPS_TAG    := fips140v1.26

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

# fips runs the tunnel, auth and expand suites inside the pinned module, in
# FIPS 140-only mode. The two settings are not the same control: GOFIPS140 picks
# which module the binary uses, GODEBUG=fips140=only makes whichever module is
# already selected refuse primitives outside its policy. Upstream documents the
# enforcement flag as best-effort, meant for testing and assessment, so it is a
# posture test; the module GOFIPS140 names is what a compliance claim rests on,
# and the post-quantum signature this program ships is available in the pinned
# module only. The data cipher is the production control under test:
# cipher.NewGCM (explicit caller-supplied IV) is refused outright in this mode,
# so a revert fails the aesgcm suites here, not just a compliance check. auth and
# expand run here to lock the posture: a non-approved primitive in either package
# fails this gate, and pkg/auth stops being policy-neutral the moment the v4
# suites land in it. The QKD session path adds two more packages that must stay
# policy-neutral under enforcement -- pkg/etsi handles fetched key material at
# the adapter boundary and pkg/seedlayer mixes it into the session seed -- so
# both run here too. The hybrid suites land the real client/server pairings
# further out -- internal/runner carries the establish-and-aggregate wiring and
# cmd/burrow carries the end-to-end stdio pairing matrix -- so those packages
# run here too: the posture the pairing cells exercise must be the posture the
# gate proves. Their 0x02 cells skip under enforcement, by design: the suite is
# inoperable in this mode, and a skip that names its reason is evidence, while
# a silent omission of the package would be a hole. The first line is the
# opt-out tripwire: crypto/fips140.WithoutEnforcement lets a caller run
# non-approved primitives with enforcement switched off, and a single stray
# call would quietly hollow out every posture claim this target makes, so no
# call site may exist anywhere in the tree.
fips:
	@if grep -rn "fips140\.WithoutEnforcement" --include='*.go' . ; then \
		echo "fips: crypto/fips140.WithoutEnforcement call sites found; the tree must never opt out of enforcement"; \
		exit 1; \
	fi
	GOFIPS140=$(FIPS_MODULE) GODEBUG=fips140=only go test -race ./pkg/tunnel/ ./pkg/auth/ ./pkg/expand/ ./pkg/etsi/ ./pkg/seedlayer/ ./internal/runner/ ./cmd/burrow/

# fips-artifact asserts the shipped binary rather than the test process: it
# builds the CLI with the module pin, then reads the build settings the
# toolchain recorded inside the artifact. The toolchain records the module with
# its hash appended (v1.26.0-<hash>), so the check anchors the field on the
# pinned version optionally followed by a hex hash: a plain substring match
# would also accept a value that continues past the hash, and an auditor
# comparing the artifact against the quoted setting should see the form the
# toolchain really writes. A plain go build records none of the three, so
# running the same checks against an unpinned build fails -- that is the
# negative control that makes this step evidence rather than ceremony.
fips-artifact:
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	GOFIPS140=$(FIPS_MODULE) go build -trimpath -o "$$tmp/burrow-fips" ./cmd/burrow; \
	out=$$(go version -m "$$tmp/burrow-fips"); \
	module_re=$$(printf '%s\n' '$(FIPS_MODULE)' | sed 's/[.]/\\./g'); \
	printf '%s\n' "$$out" | grep -qE "GOFIPS140=$$module_re(-[0-9a-f]+)?$$" || { echo "fips-artifact: artifact does not record GOFIPS140=$(FIPS_MODULE), optionally with its module hash appended; recorded settings:"; printf '%s\n' "$$out" | grep -e GOFIPS140 -e tags -e GODEBUG; exit 1; }; \
	for want in "-tags=$(FIPS_TAG)" "DefaultGODEBUG=fips140=on"; do \
		printf '%s\n' "$$out" | grep -qF -- "$$want" || { echo "fips-artifact: artifact does not record '$$want'; recorded settings:"; printf '%s\n' "$$out" | grep -e GOFIPS140 -e tags -e GODEBUG; exit 1; }; \
	done; \
	echo "fips-artifact: artifact records the pinned module $(FIPS_MODULE) (the toolchain appends the module hash)"; \
	printf '%s\n' "$$out" | grep -e GOFIPS140 -e tags -e GODEBUG

fuzz:
	go test -fuzz=FuzzExpand -fuzztime=10s ./pkg/expand
	go test -fuzz=FuzzPacketRoute -fuzztime=10s ./pkg/packet
	go test -fuzz=FuzzTunnelRoundTrip -fuzztime=10s ./pkg/tunnel
	go test -fuzz=FuzzControlFrame -fuzztime=10s ./pkg/tunnel
	go test -fuzz=FuzzConf -fuzztime=10s ./internal/conf
	go test -fuzz=FuzzHybridSeed -fuzztime=10s ./pkg/seedlayer
	go test -fuzz=FuzzNetinfoRecord -fuzztime=10s ./internal/runner
	go test -fuzz=FuzzEspDrainClassifier -fuzztime=10s ./internal/runner
	go test -fuzz=FuzzKeyRing$$ -fuzztime=10s ./pkg/auth
	go test -fuzz=FuzzKeyRingV2 -fuzztime=10s ./pkg/auth
	go test -fuzz=FuzzWireV4 -fuzztime=10s ./pkg/auth
	go test -fuzz=FuzzV4QKDWire -fuzztime=10s ./pkg/auth
	go test -fuzz=FuzzETSIKeyResponse -fuzztime=10s ./pkg/etsi

# Portability matrix. `go build` proves the shipped CLI compiles
# per target; `go vet` additionally type-checks the test files, which is how
# a unix-only test symbol sneaking back into a Windows build gets caught.
# GOOS=windows GOARCH=arm does not exist as a Go platform (Windows on 32-bit
# ARM was never a supported port), so the arm column here is windows/arm64
# plus the Linux arm build that the 32-bit alignment work covers.
WIRE_PKGS := pkg/tunnel pkg/auth pkg/packet pkg/seedlayer pkg/tun pkg/otp pkg/etsi pkg/expand

wire-freeze:
	@set -e; base=$${BASE:?usage: make wire-freeze BASE=<phase-base>}; \
	candidates="$$(git ls-files -- $(WIRE_PKGS))"; \
	if [ -z "$$candidates" ]; then \
	  echo "wire freeze: the wire-package pathspec matched no tracked files from $$(pwd) — an empty scan cannot report clean, run it from the module root"; \
	  exit 1; \
	fi; \
	touched="$$(git diff --name-only $$base..HEAD -- $(WIRE_PKGS))"; \
	filter="$$(mktemp)"; trap 'rm -f "$$filter"' EXIT; \
	for f in $${JUSTIFIED:-}; do printf '%s\n' "$$f" >> "$$filter"; done; \
	if [ -s "$$filter" ]; then \
	  out="$$(printf '%s\n' "$$touched" | grep -vxF -f "$$filter" || true)"; \
	  matched="$$(printf '%s\n' "$$touched" | grep -cxF -f "$$filter" || true)"; \
	else out="$$touched"; matched=0; fi; \
	if [ -n "$$touched" ] && [ -z "$$out" ] && [ "$$matched" = "0" ]; then \
	  echo "wire-freeze: the justified list matched none of the touched files, yet nothing was reported — the filter did not do the work, so this step cannot be trusted"; \
	  exit 1; \
	fi; \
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
