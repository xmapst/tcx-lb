// Command xvs runs a TCX load balancer configured by a YAML file.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/xmapst/xslog"

	"github.com/xmapst/xvs/internal/control"
	"github.com/xmapst/xvs/internal/daemon"
)

func main() {
	path := flag.String("config", "xvs.yaml", "YAML configuration file to load at startup and on SIGHUP")
	check := flag.Bool("check", false, "validate configuration and exit without checking local interfaces or loading BPF")
	flag.Parse()
	if flag.NArg() != 0 || *path == "" {
		flag.Usage()
		os.Exit(2)
	}

	xslog.SetLevel(slog.LevelDebug)
	if *check {
		var cfg control.Config
		plans, err := cfg.LoadFile(*path)
		if err != nil {
			slog.Error("invalid configuration", "error", err)
			os.Exit(1)
		}
		slog.Info("configuration valid", "config", *path, "interface_count", len(plans))
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGUSR1)
	var service daemon.Daemon
	err := service.Run(ctx, *path, signals)
	signal.Stop(signals)
	stop()
	if err != nil {
		slog.Error("daemon exited", "error", err)
		os.Exit(1)
	}
}
