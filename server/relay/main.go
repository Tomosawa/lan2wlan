package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/yhan-sun/p2wlan/server/internal/servicehost"
)

var (
	buildVersion = "dev"
	buildCommit  = "unknown"
)

func main() {
	args := os.Args[1:]
	if len(args) == 1 {
		switch args[0] {
		case "--version", "-version":
			fmt.Printf("p2wlan-relay %s (%s)\n", buildVersion, buildCommit)
			return
		case "--windows-service":
			args = nil
		}
	}
	if err := servicehost.Run("relay", func(ctx context.Context, options servicehost.Options, ready func()) error {
		return serveRelay(ctx, args, options, ready)
	}); err != nil {
		log.Fatal(err)
	}
}

func serveRelay(ctx context.Context, args []string, options servicehost.Options, ready func()) error {
	config, err := parseConfig(args)
	if err != nil {
		return fmt.Errorf("relay configuration: %w", err)
	}
	config.tlsCertificate = options.Certificate

	server, err := NewRelayServer(config)
	if err != nil {
		return fmt.Errorf("start relay listeners: %w", err)
	}
	defer server.Close()

	if observerAddr := server.UDPObserverAddr(); observerAddr != nil {
		log.Printf("p2wlan relay listening on %s; UDP observer on %s (limits: connections=%d, payload=%d)", server.Addr(), observerAddr, config.MaxConnections, config.MaxFramePayload)
	} else {
		log.Printf("p2wlan relay listening on %s (limits: connections=%d, payload=%d)", server.Addr(), config.MaxConnections, config.MaxFramePayload)
	}
	if config.MetricsBind != "" {
		if _, err := server.ServeMetrics(); err != nil {
			return fmt.Errorf("start relay metrics: %w", err)
		}
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Serve()
	}()
	ready()
	select {
	case <-ctx.Done():
		return server.Close()
	case <-done:
		return fmt.Errorf("relay listener stopped unexpectedly")
	}
}
