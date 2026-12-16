package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/xmapst/xvs/internal/types"
)

const (
	connectionCreated = iota + 1
	connectionEstablished
	connectionClosed
	connectionReset
	connectionExpired
)

type connectionEvents struct {
	buffer *ebpf.Map
	reader *ringbuf.Reader
	done   chan struct{}
}

type packetTuple struct {
	SourceIP        types.Address
	DestinationIP   types.Address
	SourcePort      types.Port
	DestinationPort types.Port
}

func (t packetTuple) source(family uint8) string {
	return t.SourceIP.Endpoint(family, t.SourcePort).String()
}

func (t packetTuple) destination(family uint8) string {
	return t.DestinationIP.Endpoint(family, t.DestinationPort).String()
}

// connectionEvent matches struct connection_event in bpf/conntrack.h.
type connectionEvent struct {
	ID      uint64
	Ifindex uint32
	Client  packetTuple
	Reply   packetTuple
	Proto   uint8
	Family  uint8
	Kind    uint8
	ProxyV2 uint8
}

// decode reads native-endian IDs and leaves both tuples in network byte order.
func (event *connectionEvent) decode(raw []byte) bool {
	if len(raw) != 88 {
		return false
	}
	event.ID = binary.NativeEndian.Uint64(raw)
	event.Ifindex = binary.NativeEndian.Uint32(raw[8:])
	event.Client.decode(raw[12:48])
	event.Reply.decode(raw[48:84])
	event.Proto, event.Family, event.Kind, event.ProxyV2 = raw[84], raw[85], raw[86], raw[87]
	return true
}

func (t *packetTuple) decode(raw []byte) {
	t.SourceIP = types.Address(raw[:16])
	t.DestinationIP = types.Address(raw[16:32])
	t.SourcePort = types.Port(raw[32:34])
	t.DestinationPort = types.Port(raw[34:36])
}

func (d *Daemon) startConnectionEvents() error {
	spec, err := loadBpf()
	if err != nil {
		return fmt.Errorf("read connection event map spec: %w", err)
	}
	buffer, err := ebpf.NewMap(spec.Maps[bpfMapConnectionEvents])
	if err != nil {
		return fmt.Errorf("create connection event map: %w", err)
	}
	reader, err := ringbuf.NewReader(buffer)
	if err != nil {
		return errors.Join(fmt.Errorf("open connection event reader: %w", err), buffer.Close())
	}
	d.events = &connectionEvents{buffer: buffer, reader: reader, done: make(chan struct{})}
	go d.events.log()
	return nil
}

func (e *connectionEvents) log() {
	defer close(e.done)
	var record ringbuf.Record
	for {
		if err := e.reader.ReadInto(&record); err != nil {
			if !errors.Is(err, ringbuf.ErrClosed) && !errors.Is(err, ringbuf.ErrFlushed) {
				slog.Error("failed to read connection event", slog.String("error", err.Error()))
			}
			return
		}
		var event connectionEvent
		if !event.decode(record.RawSample) {
			slog.Warn("invalid connection event size", slog.Int("size", len(record.RawSample)))
			continue
		}
		event.log()
	}
}

func (e *connectionEvents) close() error {
	if err := e.reader.Flush(); err == nil {
		<-e.done
	}
	err := e.reader.Close()
	<-e.done
	return errors.Join(err, e.buffer.Close())
}

func (event *connectionEvent) log() {
	ctx := context.Background()
	if !slog.Default().Enabled(ctx, slog.LevelInfo) {
		return
	}
	protocol := "tcp"
	if event.Proto == types.ProtocolUDP {
		protocol = "udp"
	}
	family := "ipv4"
	if event.Family == types.FamilyIPv6 {
		family = "ipv6"
	}
	fields := [9]slog.Attr{
		slog.Uint64("connection_id", event.ID),
		slog.String("address_family", family),
		slog.String("protocol", protocol),
		slog.Int64("ingress_ifindex", int64(event.Ifindex)),
		slog.String("client_addr", event.Client.source(event.Family)),
		slog.String("ingress_addr", event.Client.destination(event.Family)),
		slog.String("egress_addr", event.Reply.destination(event.Family)),
		slog.String("backend_addr", event.Reply.source(event.Family)),
	}
	attrs := fields[:8]
	if event.ProxyV2 != 0 {
		attrs = append(attrs, slog.String("proxy_protocol", "v2"))
	}
	switch event.Kind {
	case connectionCreated:
		slog.LogAttrs(ctx, slog.LevelInfo, "connection created", attrs...)
	case connectionEstablished:
		slog.LogAttrs(ctx, slog.LevelInfo, "connection established", attrs...)
	case connectionClosed:
		slog.LogAttrs(ctx, slog.LevelInfo, "connection closed", attrs...)
	case connectionReset:
		slog.LogAttrs(ctx, slog.LevelInfo, "connection reset", attrs...)
	case connectionExpired:
		slog.LogAttrs(ctx, slog.LevelInfo, "connection expired", attrs...)
	}
}
