// Package servicehost connects server lifecycles to console signals and Windows SCM.
package servicehost

import (
	"context"
	"crypto/tls"
	"os"
	"os/signal"
	"syscall"
)

type Options struct {
	HTTPSBind   string
	Certificate *tls.Certificate
}

type Serve func(context.Context, Options, func()) error

func Run(role string, serve Serve) error {
	if len(os.Args) == 2 && os.Args[1] == "--windows-service" {
		return runService(role, serve)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return serve(ctx, Options{}, func() {})
}
