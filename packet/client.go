package packet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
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

// ForwardClient runs the client side of the packet plane. It pumps in exactly
// two directions: TUN -> stream and stream -> TUN. Whichever direction ends
// first decides the result: the first error ends both and is returned; a clean
// peer EOF in either direction returns nil. ctx bounds the pumps and cancellation
// ends both cleanly.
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
	// the returned error instead of vanishing (U7).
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
	// teardown close failures ride along instead of vanishing (U7).
	return errors.Join(err, cerr)
}

// pumpTUNToStream reads packets from the TUN and frames them to the stream until
// the TUN ends or ctx is done. A clean EOF returns nil; an oversized packet is a
// counted drop and skipped; any other I/O error is fatal.
func pumpTUNToStream(ctx context.Context, tunRW io.ReadWriter, st *Stream) error {
	buf := make([]byte, MaxPacket)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, err := tunRW.Read(buf)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if n == 0 {
			continue
		}
		if err := st.WritePacket(buf[:n]); err != nil {
			if errors.Is(err, ErrTooLarge) {
				// Counted drop: the stream tracks its own oversized count.
				continue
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
			if err == io.EOF {
				return nil
			}
			return err
		}
		if _, err := tunRW.Write(pkt); err != nil {
			return err
		}
	}
}
