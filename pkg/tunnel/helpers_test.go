package tunnel

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// helpers_test.go holds the proof every serve suite uses that a serve
// loop gave up its listener, and the port-lease registry that lets a failure
// name the test that was holding the address.
//
// The proof used to be "rebind the leased address", and that conflated three
// unrelated things: a listener the loop genuinely leaked (the defect the
// assertion exists to catch), a LISTEN belonging to another process, and kernel
// port bookkeeping that survives a correct close. On CI the latter two won —
// TestServeContextCancel and TestServeRawContextCancel both failed at the rebind
// with "bind: address already in use", at 0.02s, at random ports inside the
// private range, while every listener in the binary was in fact closed. Go's
// listeners do not set SO_REUSEADDR, so a TIME_WAIT on the number is enough to
// refuse the rebind, and so is a foreign LISTEN.
//
// So the proof is the kernel's own bookkeeping instead: /proc/net/tcp names
// every socket with its state and its inode, and /proc/self/fd names the inodes
// this test binary holds. A port with no LISTEN row of ours is a port whose
// listener was closed, whoever else is using that number.

// requireListenerClosed asserts this process holds no LISTEN socket on addr's
// port once the serve loop has returned.
//
// The serve paths close their listeners synchronously (defer closeListeners,
// backed by the cancellation AfterFunc), so a caller that has already observed
// the loop return is not racing a leak in the tunnel code. What it can still
// race is Go's own close: closing a net.Listener whose Accept is blocked in
// accept4 drops the Go-side reference and defers the OS close until that syscall
// unwinds, so the LISTEN row stays in procfs, and the fd stays in /proc/self/fd,
// for a few milliseconds after the loop returns. The check is therefore polled:
// a row of ours that survives ourListenerReleaseWait is the leak the teardown
// suites pin.
//
// Polling also removes a false-attribution hazard: socket inode numbers are
// recycled, so an inode that was ours a moment ago can name another process's
// socket on the same port. Each attempt reads the rows and the fd table together
// and the next attempt re-reads both, so a stale attribution cannot survive an
// iteration; the failure carries the last pair read, every row for the port
// tagged with its owning process, and the lease that handed the address out.
func requireListenerClosed(t *testing.T, addr string) {
	t.Helper()

	port, err := addrPort(addr)
	if err != nil {
		t.Fatalf("%s: %v", addr, err)
	}

	deadline := time.Now().Add(ourListenerReleaseWait)
	var waitingSince time.Time
	for attempt := 1; ; attempt++ {
		ours, err := ownSocketInodes()
		if err != nil {
			// No procfs, or a mounted /proc that hides it: fall back to the old
			// rebind proof, which is still sound when nothing else is racing.
			requireAddrBindable(t, addr)
			return
		}
		rows, err := procSocketRows(port)
		if err != nil {
			requireAddrBindable(t, addr)
			return
		}

		mine := ourListeners(rows, ours)
		if len(mine) == 0 {
			if attempt > 1 {
				t.Logf("%s: listener fd finished closing %v after the loop returned",
					addr, time.Since(waitingSince).Round(10*time.Millisecond))
			}
			// The invariant holds. A LISTEN that is not ours means the number is
			// in use by another process, which is worth a log line: it explains
			// any later rebind refusal in the run without implicating this loop.
			if len(rows) > 0 {
				t.Logf("%s: listener released; %s", addr, formatProcRows(rows, ours))
			}
			return
		}
		if waitingSince.IsZero() {
			waitingSince = time.Now()
		}
		if time.Now().After(deadline) {
			failure := fmt.Sprintf(
				"%s: our listener is still bound %v after the serve loop returned: %s",
				addr, time.Since(waitingSince).Round(10*time.Millisecond), formatProcRows(rows, ours))
			if lease, ok := leaseOf(addr); ok {
				failure += fmt.Sprintf(" (address leased as #%d by %s)", lease.index, lease.test)
			}
			t.Fatalf("%s", failure)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ourListenerReleaseWait bounds how long a listener of ours may still appear in
// procfs after its serve loop returned: the accept syscall unwinding is a
// scheduling delay, not a lease, so the bound is the same order as the suite's
// other kernel-timing tolerances.
const ourListenerReleaseWait = 2 * time.Second

// ourListeners returns the rows that are LISTEN sockets of this process.
func ourListeners(rows []procSocketRow, ours map[string]bool) []procSocketRow {
	var mine []procSocketRow
	for _, row := range rows {
		if row.state == tcpStateListen && ours[row.inode] {
			mine = append(mine, row)
		}
	}
	return mine
}

// requireAddrBindable is the procfs-free fallback: the address must become
// bindable, retried inside a bounded window because a bind can transiently lose
// to kernel port bookkeeping — the same tolerance TestListenDialTCP documents
// for ":0 occasionally handing back a port still in TIME_WAIT".
func requireAddrBindable(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var lastErr error
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			_ = ln.Close()
			return
		}
		lastErr = err
		if time.Now().After(deadline) {
			t.Fatalf("address %s still not bindable after 2s: %v", addr, lastErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// addrPort pulls the port out of a host:port address.
func addrPort(addr string) (int, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(portStr)
}

// procSocketRow is one /proc/net/tcp entry, decoded just far enough to name the
// socket's state and owner.
type procSocketRow struct {
	local  string
	remote string
	state  string
	inode  string
}

func (r procSocketRow) String() string {
	return fmt.Sprintf("local=%s remote=%s state=%s inode=%s", r.local, r.remote, r.state, r.inode)
}

const tcpStateListen = "LISTEN"

// tcpStateNames maps the hex state codes procfs prints to the TCP_STATE names,
// so a CI log reads as a state instead of a magic number.
var tcpStateNames = map[string]string{
	"01": "ESTABLISHED",
	"02": "SYN_SENT",
	"03": "SYN_RECV",
	"04": "FIN_WAIT1",
	"05": "FIN_WAIT2",
	"06": "TIME_WAIT",
	"07": "CLOSE",
	"08": "CLOSE_WAIT",
	"09": "LAST_ACK",
	"0A": tcpStateListen,
	"0B": "CLOSING",
}

// procSocketRows returns every tcp socket whose LOCAL port is port, from both
// procfs tables. The layout is the one documented in tcp(7): the fields used
// here are local_address, rem_address, st and inode at fixed positions after
// the header row. procfs is read directly because CI images ship neither ss nor
// netstat.
func procSocketRows(port int) ([]procSocketRow, error) {
	wantSuffix := fmt.Sprintf(":%04X", port)
	var rows []procSocketRow

	readTable := func(path string) error {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil // no IPv6 table on this box; the other one still answers
		}
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()

		sc := bufio.NewScanner(f)
		for header := true; sc.Scan(); header = false {
			if header {
				continue
			}
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 {
				continue
			}
			if !strings.HasSuffix(strings.ToUpper(fields[1]), wantSuffix) {
				continue
			}
			state := strings.ToUpper(fields[3])
			if named, ok := tcpStateNames[state]; ok {
				state = named
			}
			rows = append(rows, procSocketRow{
				local:  fields[1],
				remote: fields[2],
				state:  state,
				inode:  fields[9],
			})
		}
		return sc.Err()
	}

	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if err := readTable(path); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// ownSocketInodes returns the inode of every socket this process holds, read
// off the /proc/self/fd links. A socket the test closed is already absent from
// this set, which is what turns "no LISTEN row of ours" into a close proof.
func ownSocketInodes() (map[string]bool, error) {
	const fdDir = "/proc/self/fd"
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, err
	}
	inodes := make(map[string]bool, len(entries))
	for _, entry := range entries {
		link, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil {
			continue // descriptor vanished mid-scan
		}
		if rest, ok := strings.CutPrefix(link, "socket:["); ok {
			inodes[strings.TrimSuffix(rest, "]")] = true
		}
	}
	return inodes, nil
}

// formatProcRows renders rows for a log or failure line, marking which process
// owns each one.
func formatProcRows(rows []procSocketRow, ours map[string]bool) string {
	if len(rows) == 0 {
		return "no /proc/net/tcp row for this port"
	}
	parts := make([]string, 0, len(rows))
	for _, row := range rows {
		owner := "other process"
		if ours[row.inode] {
			owner = "this process"
		}
		parts = append(parts, fmt.Sprintf("[%s owner=%s]", row, owner))
	}
	return strings.Join(parts, " ")
}

// portLease records who was handed which address, so a teardown proof that
// fails can name the leasing test and the position in the allocator walk.
type portLease struct {
	index int32
	test  string
}

var (
	portLeaseMu sync.Mutex
	portLeases  = map[string]portLease{}
)

// recordLease notes that addr was handed to test at walk position index.
func recordLease(addr string, index int32, test string) {
	portLeaseMu.Lock()
	defer portLeaseMu.Unlock()
	portLeases[addr] = portLease{index: index, test: test}
}

// leaseOf returns the most recent lease for addr.
func leaseOf(addr string) (portLease, bool) {
	portLeaseMu.Lock()
	defer portLeaseMu.Unlock()
	lease, ok := portLeases[addr]
	return lease, ok
}

// dumpStacks fails the test with every goroutine's stack, so a bounded wait
// that fired names the goroutine that stalled instead of just the bound.
func dumpStacks(t *testing.T, msg string) {
	t.Helper()
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	t.Fatalf("%s\n%s", msg, buf[:n])
}

// waitSendSlotHeld blocks until a goroutine provably owns c's send slot: the
// slot token is observable in the channel exactly while a sender holds the
// send path.
func waitSendSlotHeld(t *testing.T, c *Conn, what string) {
	t.Helper()
	deadline := time.Now().Add(rawPeerWait)
	for len(c.sendSlot) == 0 {
		if time.Now().After(deadline) {
			dumpStacks(t, "nobody holds the send slot for "+what)
		}
		time.Sleep(time.Millisecond)
	}
}
