package packet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
)

// ParseIPv4Dest extracts the destination IPv4 address from an IPv4 packet's
// destination field. ok is false for a non-IPv4 packet (version nibble != 4) or
// a packet too short to hold an IPv4 header.
func ParseIPv4Dest(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	if pkt[0]>>4 != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]}), true
}

// ParseIPv6Dest extracts the destination IPv6 address from an IPv6 packet's
// destination field. ok is false for a non-IPv6 packet (version nibble != 6) or
// a packet too short to hold an IPv6 header.
func ParseIPv6Dest(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 40 {
		return netip.Addr{}, false
	}
	if pkt[0]>>4 != 6 {
		return netip.Addr{}, false
	}
	var dst [16]byte
	copy(dst[:], pkt[24:40])
	return netip.AddrFrom16(dst), true
}

// ParseIPv4Src extracts the source IPv4 address from an IPv4 packet's source
// field. ok is false for a non-IPv4 packet (version nibble != 4) or a packet
// too short to hold an IPv4 header.
func ParseIPv4Src(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	if pkt[0]>>4 != 4 {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]}), true
}

// ParseIPv6Src extracts the source IPv6 address from an IPv6 packet's source
// field. ok is false for a non-IPv6 packet (version nibble != 6) or a packet
// too short to hold an IPv6 header.
func ParseIPv6Src(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 40 {
		return netip.Addr{}, false
	}
	if pkt[0]>>4 != 6 {
		return netip.Addr{}, false
	}
	var src [16]byte
	copy(src[:], pkt[8:24])
	return netip.AddrFrom16(src), true
}

// ErrDeviceFailure reports that this side's own packet device stopped working
// while the session was still live: its read reached the end of the stream, or
// it reported an end with no packet, with nothing — no cancellation, no Close —
// asking for it. That is the shape of a kernel that removed the interface from
// under a running session, and it is a failure owned by THIS side: a peer's
// clean EOF frame ends the stream half of the same forwarder with nil, so
// treating a local end as clean would let a machine with no tunnel report a
// healthy session and exit 0.
var ErrDeviceFailure = errors.New("packet: local device failure")

// deviceFailure wraps a device-level failure with the reason it happened, so
// the operator reads which end died and a classifier can still match the class
// with errors.Is.
func deviceFailure(cause error) error {
	return fmt.Errorf("%w: %w", ErrDeviceFailure, cause)
}

// ForwardClient runs the client side of the packet plane. It pumps in exactly
// two directions: TUN -> stream and stream -> TUN. Whichever direction ends
// first decides the result: the first error ends both and is returned; a clean
// peer EOF in either direction returns nil. ctx bounds the pumps and cancellation
// ends both cleanly.
//
// For a REAL tun.Device, cancelling ctx is the only clean stop: ForwardClient
// closes the device on the way out, and the tun device does not report an
// error it can hand back — so the caller owns the ctx lifecycle and must not
// rely on a pump-side error to end a healthy session.
// A local device that ends on its own is the exception to "a clean end returns
// nil": see ErrDeviceFailure.
//
// Oversized packets (over the stream MTU) are counted drops, never fragmented.
func ForwardClient(ctx context.Context, tunRW io.ReadWriter, st *Stream) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu       sync.Mutex
		firstErr error
		once     atomic.Bool
	)
	// recordFirst stores the outcome of whichever pump returns first; later
	// pumps do not override it.
	recordFirst := func(err error) {
		if once.CompareAndSwap(false, true) {
			mu.Lock()
			firstErr = err
			mu.Unlock()
		}
	}
	// closeResources closes both ends once so the other pump, if blocked in a
	// Read, unblocks and returns. Close failures are collected and joined into
	// the returned error instead of vanishing.
	var closeOnce sync.Once
	var closeMu sync.Mutex
	var closeErrs error
	closeResources := func() {
		closeOnce.Do(func() {
			var errs []error
			if err := st.Close(); err != nil {
				errs = append(errs, fmt.Errorf("packet: close stream: %w", err))
			}
			if c, ok := tunRW.(io.Closer); ok {
				if err := c.Close(); err != nil {
					errs = append(errs, fmt.Errorf("packet: close TUN device: %w", err))
				}
			}
			if len(errs) > 0 {
				closeMu.Lock()
				closeErrs = errors.Join(errs...)
				closeMu.Unlock()
			}
		})
	}

	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(2)
	go func() {
		wg.Wait()
		close(done)
	}()
	go func() {
		defer wg.Done()
		err := pumpTUNToStream(ctx, tunRW, st)
		recordFirst(err)
		cancel()
		closeResources()
	}()
	go func() {
		defer wg.Done()
		err := pumpStreamToTUN(ctx, st, tunRW)
		recordFirst(err)
		closeResources()
		cancel()
	}()
	// Watchdog: with a real TUN device a pump blocked in Read only unblocks
	// when the device is closed, and closeResources otherwise runs only after
	// a pump returns. On cancellation, close both ends so the blocked pump
	// wakes; the pumps see ctx.Done and exit cleanly.
	go func() {
		select {
		case <-ctx.Done():
			closeResources()
		case <-done:
		}
	}()
	wg.Wait()

	mu.Lock()
	err := firstErr
	mu.Unlock()
	closeMu.Lock()
	cerr := closeErrs
	closeMu.Unlock()
	// The pump outcome stays the primary cause (errors.Is still finds it);
	// teardown close failures ride along instead of vanishing.
	return errors.Join(err, cerr)
}

// pumpTUNToStream reads packets from the TUN and frames them to the stream until
// the TUN ends or ctx is done. An oversized packet is a counted drop and skipped;
// any I/O error is fatal.
//
// The local end of the device is where the honesty lives. An end that arrives
// while the session is still live — a clean end of stream, or a read that
// reports an end with no packet — is ErrDeviceFailure, because nothing on this
// side asked the device to stop: the interface is gone. An end that arrives
// after cancellation is this process's own teardown (the watchdog closes the
// device precisely so a pump blocked in Read can return), so it stays clean.
func pumpTUNToStream(ctx context.Context, tunRW io.ReadWriter, st *Stream) error {
	buf := make([]byte, MaxPacket)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, err := tunRW.Read(buf)
		if ctx.Err() != nil {
			// Cancellation ends both pumps cleanly, whatever the device answers
			// on the way out: the watchdog closes the device precisely so a pump
			// blocked in Read can return, and the end or error it answers with is
			// this process's own teardown.
			return nil
		}
		if err != nil {
			if err == io.EOF {
				return deviceFailure(io.EOF)
			}
			// A kernel that removed the interface under a running session
			// answers the read with EIO (disconnected tun file), EBADFD
			// (tun_chr_read_iter: !tun → -EBADFD) or ENODEV; all are this
			// side's device dying, not a transient read error. Match the
			// server side's device-death classification.
			if errors.Is(err, syscall.EBADFD) || errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.EIO) {
				return deviceFailure(err)
			}
			return err
		}
		if n == 0 {
			// A device that reports an end of stream by returning no bytes is
			// ending itself, not being closed by us.
			return deviceFailure(io.EOF)
		}
		if err := st.WritePacket(buf[:n]); err != nil {
			if errors.Is(err, ErrTooLarge) {
				// Counted drop: the stream tracks its own oversized count.
				continue
			}
			// A write error after cancellation is this process's own teardown
			// (the watchdog closes the stream precisely so a pump parked in a
			// write can return), so it stays clean — mirrors the post-Read rule.
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// pumpStreamToTUN reads framed packets from the stream and writes them to the TUN
// until the stream ends or ctx is done. A clean peer EOF returns nil; any other
// error is fatal.
func pumpStreamToTUN(ctx context.Context, st *Stream, tunRW io.ReadWriter) error {
	buf := make([]byte, MaxPacket)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		pkt, err := st.ReadPacket(buf)
		if err != nil {
			if ctx.Err() != nil {
				// Cancellation ends both pumps cleanly, whatever the stream
				// answers on the way out: the teardown close exists precisely
				// so a pump parked in Read can return — mirrors the TUN pump's
				// post-Read rule and this pump's post-Write rule.
				return nil
			}
			if err == io.EOF {
				return nil
			}
			return err
		}
		if _, err := tunRW.Write(pkt); err != nil {
			if ctx.Err() != nil {
				// Cancellation ends the pumps cleanly, whatever the device
				// answers on the way out.
				return nil
			}
			// A kernel that removed the interface under a running session
			// answers the downlink write with EIO (disconnected tun file),
			// EBADFD (detached persistent fd), ENODEV, or the interface-down
			// classes ENETDOWN/ENETUNREACH/EHOSTUNREACH — exactly the set the
			// server's deviceWriteDeath names. Match that classification
			// instead of reporting a local failure.
			if errors.Is(err, syscall.EBADFD) || errors.Is(err, syscall.ENODEV) ||
				errors.Is(err, syscall.EIO) || errors.Is(err, syscall.ENETDOWN) ||
				errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
				return deviceFailure(err)
			}
			return err
		}
	}
}
