//go:build linux

package xfrm

import (
	"fmt"
	"syscall"

	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// EventKind is the kind of XFRM multicast notification parsed into an Event.
type EventKind uint8

const (
	// EventExpire is a lifetime expiry notification: the kernel reports an SA
	// reaching its soft or hard lifetime.
	EventExpire EventKind = iota
	// EventAcquire is a kernel SA-acquire request: traffic matched a policy
	// whose SA is missing, so the kernel asks for one to be installed.
	EventAcquire
)

// String makes the kind readable in diagnostics without printing any key
// material (there is none on these events anyway).
func (k EventKind) String() string {
	switch k {
	case EventExpire:
		return "expire"
	case EventAcquire:
		return "acquire"
	default:
		return fmt.Sprintf("event %d", k)
	}
}

// Event is one parsed XFRM multicast notification, small and typed: the SPI
// and reqid identify the SA, Hard marks a hard expiry (EXPIRE events only).
// No key material rides on these messages, so nothing sensitive can leak
// through the channel.
type Event struct {
	Kind  EventKind
	SPI   uint32
	ReqID int
	Hard  bool
}

// Subscription is a live XFRM multicast subscription over the expire and
// acquire groups. The caller closes it; after Close the events channel is
// closed and the subscription goroutine has exited.
type Subscription struct {
	events chan Event
	done   chan struct{}
	sock   *nl.NetlinkSocket
}

// Subscribe opens the subscription on the expire and acquire multicast groups
// of the current network namespace and starts the parse goroutine. The socket
// needs no privilege to open; delivering events requires the kernel to emit
// them, which happens under traffic and lifetime pressure regardless of
// privilege.
func Subscribe() (*Subscription, error) {
	sock, err := nl.SubscribeAt(netns.None(), netns.None(), unix.NETLINK_XFRM,
		nl.XFRMNLGRP_EXPIRE, nl.XFRMNLGRP_ACQUIRE)
	if err != nil {
		return nil, fmt.Errorf("xfrm: subscribe to expire/acquire multicast: %w", err)
	}
	s := &Subscription{
		events: make(chan Event),
		done:   make(chan struct{}),
		sock:   sock,
	}
	go s.pump()
	return s, nil
}

// Events returns the channel of typed events. The channel is closed when the
// subscription ends, so a ranging loop over it terminates with Close.
func (s *Subscription) Events() <-chan Event {
	return s.events
}

// Close ends the subscription: it closes the done channel and the socket, the
// goroutine exits on the next receive error, and the events channel is closed
// as the goroutine leaves. Close may be called once only.
func (s *Subscription) Close() {
	close(s.done)
	s.sock.Close()
}

// pump is the parse goroutine: it receives kernel messages, parses each into a
// typed Event, and forwards it. Malformed or unknown payloads are skipped, not
// fatal — a subscription outlives any single bad message. Sends are guarded by
// the done channel so Close never leaves the goroutine blocked.
func (s *Subscription) pump() {
	defer close(s.events)
	for {
		msgs, _, err := s.sock.Receive()
		if err != nil {
			return
		}
		for _, m := range msgs {
			ev, ok := parseXfrmEvent(m)
			if !ok {
				continue
			}
			select {
			case s.events <- ev:
			case <-s.done:
				return
			}
		}
	}
}

// parseXfrmEvent turns one netlink message into a typed Event. EXPIRE carries
// the xfrm_user_expire payload (the SA info plus the hard flag); ACQUIRE
// carries the bare xfrm_usersa_info payload. The SPI is big-endian on the
// wire, so it is swapped to host order; reqid arrives in host order. Messages
// of other types or short payloads are reported as unparseable and skipped.
func parseXfrmEvent(m syscall.NetlinkMessage) (Event, bool) {
	switch m.Header.Type {
	case nl.XFRM_MSG_EXPIRE:
		if len(m.Data) < nl.SizeofXfrmUserExpire {
			return Event{}, false
		}
		msg := nl.DeserializeXfrmUserExpire(m.Data)
		return Event{
			Kind:  EventExpire,
			SPI:   nl.Swap32(msg.XfrmUsersaInfo.Id.Spi),
			ReqID: int(msg.XfrmUsersaInfo.Reqid),
			Hard:  msg.Hard == 1,
		}, true
	case nl.XFRM_MSG_ACQUIRE:
		if len(m.Data) < nl.SizeofXfrmUsersaInfo {
			return Event{}, false
		}
		msg := nl.DeserializeXfrmUsersaInfo(m.Data)
		return Event{
			Kind:  EventAcquire,
			SPI:   nl.Swap32(msg.Id.Spi),
			ReqID: int(msg.Reqid),
		}, true
	default:
		return Event{}, false
	}
}
