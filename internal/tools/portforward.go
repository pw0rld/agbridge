package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/streamproto"
)

const (
	streamReadBufSize = 32 * 1024
	streamDialTimeout = 5 * time.Second
)

var errStreamHostForbidden = errors.New("host_forbidden")

// StreamSender writes one inner frame back to the bridge. The daemon
// wrapper is responsible for wrapping it in a Route frame for transport.
type StreamSender func(inner proto.Frame) error

// StreamOptions configures target host restrictions for HandleStreamOpenWithOptions.
type StreamOptions struct {
	// AllowNonLoopback permits connecting to non-loopback hosts when true.
	// Link-local metadata, multicast, broadcast, and unspecified addresses
	// remain unconditionally blocked.
	AllowNonLoopback bool
}

// HandleStreamOpen dials req.RemoteHost:req.RemotePort (restricted to local
// loopback by default) and shuttles bytes between the TCP connection and the
// WSS link. Both shuttle goroutines are tracked with a sync.WaitGroup and
// sender errors are propagated cleanly.
func HandleStreamOpen(ctx context.Context, req streamproto.StreamOpen, forbidden []int, inbound <-chan streamproto.StreamData, sender StreamSender) error {
	return HandleStreamOpenWithOptions(ctx, req, forbidden, inbound, sender, StreamOptions{})
}

// HandleStreamOpenWithOptions runs HandleStreamOpen with explicit host options.
func HandleStreamOpenWithOptions(ctx context.Context, req streamproto.StreamOpen, forbidden []int, inbound <-chan streamproto.StreamData, sender StreamSender, opts StreamOptions) error {
	emitAck := func(ok bool, errStr string) error {
		ack := streamproto.StreamAck{StreamID: req.StreamID, Ok: ok, Err: errStr}
		payload, _ := ack.Encode()
		return sender(proto.Frame{Type: proto.FrameTypeStreamAck, ReqID: req.StreamID, Payload: payload})
	}

	if req.RemotePort < 1 || req.RemotePort > 65535 {
		return emitAck(false, "invalid_port")
	}
	for _, p := range forbidden {
		if p == req.RemotePort {
			return emitAck(false, "port_forbidden")
		}
	}

	host := strings.TrimSpace(req.RemoteHost)
	if host == "" {
		host = "127.0.0.1"
	}
	if err := validateStreamHost(host, opts); err != nil {
		return emitAck(false, "host_forbidden")
	}

	dialer := &net.Dialer{
		Timeout: streamDialTimeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			resolvedHost, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: %v", errStreamHostForbidden, err)
			}
			addr, err := parseNormalizedAddr(resolvedHost)
			if err != nil {
				return fmt.Errorf("%w: %v", errStreamHostForbidden, err)
			}
			return checkStreamResolvedIP(addr, opts)
		},
	}

	addr := net.JoinHostPort(host, strconv.Itoa(req.RemotePort))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if errors.Is(err, errStreamHostForbidden) {
			return emitAck(false, "host_forbidden")
		}
		return emitAck(false, err.Error())
	}
	if err := emitAck(true, ""); err != nil {
		_ = conn.Close()
		return err
	}

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		wg           sync.WaitGroup
		errMu        sync.Mutex
		firstSendErr error
	)
	recordSendErr := func(serr error) {
		if serr == nil {
			return
		}
		errMu.Lock()
		if firstSendErr == nil {
			firstSendErr = serr
		}
		errMu.Unlock()
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		buf := make([]byte, streamReadBufSize)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				data := make([]byte, n)
				copy(data, buf[:n])
				sd := streamproto.StreamData{StreamID: req.StreamID, Data: data}
				payload, _ := sd.Encode()
				if serr := sender(proto.Frame{Type: proto.FrameTypeStreamData, ReqID: req.StreamID, Payload: payload}); serr != nil {
					recordSendErr(serr)
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		defer cancel()
		for {
			select {
			case <-streamCtx.Done():
				return
			case d, ok := <-inbound:
				if !ok {
					return
				}
				if _, werr := conn.Write(d.Data); werr != nil {
					return
				}
			}
		}
	}()

	<-streamCtx.Done()
	_ = conn.Close()
	wg.Wait()

	errMu.Lock()
	sendErr := firstSendErr
	errMu.Unlock()
	if sendErr != nil {
		return sendErr
	}

	closeFrame := streamproto.StreamClose{StreamID: req.StreamID}
	payload, _ := closeFrame.Encode()
	if err := sender(proto.Frame{Type: proto.FrameTypeStreamClose, ReqID: req.StreamID, Payload: payload}); err != nil {
		return err
	}
	return nil
}

func validateStreamHost(host string, opts StreamOptions) error {
	if addr, err := parseNormalizedAddr(host); err == nil {
		return checkStreamResolvedIP(addr, opts)
	}
	if !opts.AllowNonLoopback && !strings.EqualFold(host, "localhost") {
		return errStreamHostForbidden
	}
	return nil
}

func checkStreamResolvedIP(addr netip.Addr, opts StreamOptions) error {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return errStreamHostForbidden
	}
	if addr.IsUnspecified() || (addr.Is4() && addr.As4()[0] == 0) {
		return errStreamHostForbidden
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return errStreamHostForbidden
	}
	if addr.IsMulticast() || addr == ipv4BroadcastIP {
		return errStreamHostForbidden
	}
	if !opts.AllowNonLoopback && !addr.IsLoopback() {
		return errStreamHostForbidden
	}
	return nil
}
