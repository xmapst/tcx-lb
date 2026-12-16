package daemon

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

type slowWorker struct {
	reader                *ringbuf.Reader
	done                  chan struct{}
	sent, failed, limited atomic.Uint64
}

func (dp *dataplane) startSlowWorker() error {
	reader, err := ringbuf.NewReader(dp.objects.SlowEvents)
	if err != nil {
		return err
	}
	dp.slow = &slowWorker{reader: reader, done: make(chan struct{})}
	go dp.slow.run()
	return nil
}

func (w *slowWorker) close() {
	if w == nil {
		return
	}
	w.reader.Close()
	<-w.done
}

type rawSender struct {
	fd   int
	mark uint32
}

func (s *rawSender) close() {
	if s.fd >= 0 {
		unix.Close(s.fd)
	}
}

func (s *rawSender) send(ip []byte, mark uint32) error {
	var dst unix.Sockaddr
	family := unix.AF_INET
	if ip[0]>>4 == 4 {
		dst = &unix.SockaddrInet4{Addr: [4]byte(ip[16:20])}
	} else {
		family = unix.AF_INET6
		dst = &unix.SockaddrInet6{Addr: [16]byte(ip[24:40])}
	}
	if s.fd < 0 {
		fd, err := unix.Socket(family, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.IPPROTO_RAW)
		if err != nil {
			return err
		}
		s.fd = fd
	}
	if mark != s.mark {
		if err := unix.SetsockoptInt(s.fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
			return err
		}
		s.mark = mark
	}
	return unix.Sendto(s.fd, ip, 0, dst)
}

func (w *slowWorker) run() {
	defer close(w.done)
	v4, v6 := rawSender{fd: -1}, rawSender{fd: -1}
	defer v4.close()
	defer v6.close()
	var record ringbuf.Record
	var nextLog, reset time.Time
	var generated int
	for {
		if err := w.reader.ReadInto(&record); err != nil {
			if !errors.Is(err, ringbuf.ErrClosed) {
				slog.Error("packet exception reader failed", "error", err)
			}
			return
		}
		var meta slowInfo
		n, err := binary.Decode(record.RawSample, binary.NativeEndian, &meta)
		if err != nil || len(record.RawSample) <= n {
			w.failed.Add(1)
			continue
		}
		ip := record.RawSample[n:]
		now := time.Now()
		if meta.Kind == slowFragment {
			err = fragmentIPv4(ip, int(meta.MTU), func(fragment []byte) error { return v4.send(fragment, meta.Mark) })
		} else {
			if !now.Before(reset) {
				reset = now.Add(time.Second)
				generated = 0
			}
			if generated >= 1000 {
				w.limited.Add(1)
				continue
			}
			packet := meta.icmpPacket(ip)
			if packet == nil {
				w.failed.Add(1)
				continue
			}
			generated++
			sender := &v4
			if packet[0]>>4 == 6 {
				sender = &v6
			}
			err = sender.send(packet, meta.Mark)
		}
		if err == nil {
			w.sent.Add(1)
			continue
		}
		w.failed.Add(1)
		if now.After(nextLog) {
			nextLog = now.Add(10 * time.Second)
			slog.Warn("send packet exception", "kind", meta.Kind, "error", err)
		}
	}
}
