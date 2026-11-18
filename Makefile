# burrow — build/test/lint helpers (module `burrow`, go 1.27).
# The library packages (`expand`, `otp`, `tunnel`, `seedlayer`, `etsi`) are stdlib-only;
# `cmd/burrow` uses Cobra (a deliberate CLI-only dependency exception).
#
#   make test     go test -race ./...
#   make vet      go vet ./...
#   make fmt      gofmt -l . (list unformatted) + gofmt -w . (write in place)
#   make fuzz     go test -fuzz=FuzzExpand -fuzztime=10s .
#                 go test -fuzz=FuzzTunnelRoundTrip -fuzztime=10s ./tunnel
#                 go test -fuzz=FuzzControlFrame -fuzztime=10s ./tunnel
#   make all      vet test fmt (in order)
#
# `go` / `gofmt` are assumed on PATH. Only the Cobra dependency is external.

.PHONY: all test vet fmt fuzz

all: vet test fmt

test:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -l .
	gofmt -w .

fuzz:
	go test -fuzz=FuzzExpand -fuzztime=10s .
	go test -fuzz=FuzzTunnelRoundTrip -fuzztime=10s ./tunnel
	go test -fuzz=FuzzControlFrame -fuzztime=10s ./tunnel
