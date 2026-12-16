// Package daemon manages the TCX dataplane and backend probes.
package daemon

import (
	"context"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/xmapst/xvs/internal/control"
)

// Daemon manages the active ingress programs, health checks and shared
// connection tables. Its zero value is ready to run.
type Daemon struct {
	dataplanes      map[int]*dataplane
	events          *connectionEvents
	dialer          net.Dialer
	conntrack       control.ConntrackConfig
	nextGC          time.Time
	lastGC          gcResult
	maintenanceDone chan struct{}
}

// Run loads path and serves until ctx is canceled. SIGHUP reloads the same
// file and SIGUSR1 requests a snapshot of the current counters.
func (d *Daemon) Run(ctx context.Context, path string, signals <-chan os.Signal) error {
	defer d.close()
	if err := d.reload(path); err != nil {
		return err
	}
	slog.Info("xvs started", "config", path, "pid", os.Getpid())

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	// The buffer fits every outstanding worker, including during shutdown.
	results := make(chan healthJob, maxProbes)
	var workers sync.WaitGroup
	defer workers.Wait()
	running := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case sig, ok := <-signals:
			if !ok {
				signals = nil
				continue
			}
			switch sig {
			case syscall.SIGHUP:
				if err := d.reload(path); err != nil {
					slog.Error("reload failed, keeping previous configuration", "error", err)
				}
			case syscall.SIGUSR1:
				d.waitMaintenance()
				d.logStats()
				d.startScan(scanForStats)
			}
		case job := <-results:
			running--
			d.recordProbe(job)
		case now := <-ticker.C:
			d.gcTick(now)
			for _, job := range d.healthTick(now, maxProbes-running) {
				running++
				workers.Go(func() {
					job.err = d.probe(ctx, job.key, job.state.check)
					results <- job
				})
			}
		}
	}
}

func (d *Daemon) close() {
	d.waitMaintenance()
	for _, active := range d.dataplanes {
		slog.Info("detaching tcx programs", slog.String("interface_name", active.config.Iface))
		if err := active.close(); err != nil {
			slog.Warn("failed to close dataplane",
				slog.String("interface_name", active.config.Iface),
				slog.String("error", err.Error()),
			)
		}
	}
	d.dataplanes = nil
	d.closeEvents()
}

func (d *Daemon) closeEvents() {
	if d.events != nil {
		if err := d.events.close(); err != nil {
			slog.Warn("failed to close connection events", slog.String("error", err.Error()))
		}
		d.events = nil
	}
}
