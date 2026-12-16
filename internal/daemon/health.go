package daemon

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"time"

	"github.com/xmapst/xvs/internal/control"
)

type healthReport struct {
	Status    string
	LastCheck time.Time
	Error     string
	Successes int
	Failures  int
}

type healthState struct {
	healthReport
	check   control.HealthCheck
	next    time.Time
	running bool
}

func (dp *dataplane) initHealth(old *dataplane) {
	dp.health = make(map[control.BackendKey]*healthState)
	for i := range dp.config.Listeners {
		listener := &dp.config.Listeners[i]
		if listener.Health == nil {
			continue
		}
		for _, member := range listener.Targets() {
			key := listener.BackendKey(member.Addr)
			state := &healthState{healthReport: healthReport{Status: "pending"}, check: *listener.Health}
			if old != nil {
				if prev := old.health[key]; prev != nil && prev.check == state.check {
					state.healthReport = prev.healthReport
				}
			}
			dp.health[key] = state
		}
	}
}

func (dp *dataplane) unavailable() map[control.BackendKey]bool {
	down := make(map[control.BackendKey]bool)
	for key, state := range dp.health {
		if state.Status == "down" {
			down[key] = true
		}
	}
	return down
}

// record reports whether this probe changed the endpoint's eligibility.
// Pending endpoints remain eligible until the failure threshold is reached.
func (h *healthReport) record(check control.HealthCheck, now time.Time, err error) bool {
	wasDown := h.Status == "down"
	h.LastCheck = now
	if err != nil {
		h.Error = err.Error()
		h.Successes = 0
		h.Failures++
		if h.Failures >= check.Fall {
			h.Status = "down"
		}
	} else {
		h.Error = ""
		h.Failures = 0
		h.Successes++
		if !wasDown || h.Successes >= check.Rise {
			h.Status = "up"
		}
	}
	return wasDown != (h.Status == "down")
}

// probe uses the listener protocol and the backend's own address and port.
func (d *Daemon) probe(ctx context.Context, key control.BackendKey, check control.HealthCheck) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(check.TimeoutMS)*time.Millisecond)
	defer cancel()
	if key.Protocol != "tcp" && key.Protocol != "udp" {
		return fmt.Errorf("unsupported listener protocol %q", key.Protocol)
	}
	conn, err := d.dialer.DialContext(ctx, key.Protocol, key.Addr.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	if key.Protocol == "tcp" {
		return nil
	}

	// A connected UDP socket accepts datagrams only from the target. Dial
	// alone does not test reachability. Bound both I/O and shutdown time.
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if n, err := conn.Write([]byte(check.Payload)); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("send udp probe: %w", err)
	} else if n != len(check.Payload) {
		return io.ErrShortWrite
	}
	var reply [1]byte
	n, err := conn.Read(reply[:])
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("receive udp probe: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("empty udp probe reply")
	}
	return nil
}

const maxProbes = 64

type healthJob struct {
	dp    *dataplane
	key   control.BackendKey
	state *healthState
	err   error
}

// healthTick publishes pending changes once per ingress and dispatches
// the oldest due probes first when the worker pool is busy.
func (d *Daemon) healthTick(now time.Time, limit int) []healthJob {
	var jobs []healthJob
	for _, dp := range d.dataplanes {
		if dp.healthDirty {
			if err := dp.selection.Update(dp.unavailable()); err != nil {
				if dp.healthError == "" {
					slog.Error("failed to update backend tables", "iface", dp.config.Iface, "error", err)
				}
				dp.healthError = err.Error()
			} else {
				dp.healthError = ""
				dp.healthDirty = false
			}
		}
		if limit == 0 {
			continue
		}
		for key, state := range dp.health {
			if !state.running && !now.Before(state.next) {
				jobs = append(jobs, healthJob{dp: dp, key: key, state: state})
			}
		}
	}
	if len(jobs) > limit {
		slices.SortFunc(jobs, func(a, b healthJob) int { return a.state.next.Compare(b.state.next) })
		jobs = jobs[:limit]
	}
	for _, job := range jobs {
		job.state.running = true
		job.state.next = now.Add(time.Duration(job.state.check.IntervalMS) * time.Millisecond)
	}
	return jobs
}

func (d *Daemon) recordProbe(job healthJob) {
	if d.dataplanes[job.dp.ifaceIndex] != job.dp {
		return
	}
	job.state.running = false
	if job.state.record(job.state.check, time.Now(), job.err) {
		job.dp.healthDirty = true
		slog.Info("backend health changed", "iface", job.dp.config.Iface, "listener", job.key.Listener, "protocol", job.key.Protocol, "endpoint", job.key.Addr, "status", job.state.Status)
	}
}
