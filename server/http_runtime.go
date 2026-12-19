package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/yhan-sun/p2wlan/server/internal/servicehost"
)

func serveControlHTTP(ctx context.Context, bind string, options servicehost.Options, handler http.Handler, ready func()) error {
	listener, err := net.Listen("tcp", bind)
	if err != nil {
		return fmt.Errorf("bind Control HTTP: %w", err)
	}
	defer listener.Close()
	primary := controlHTTPServer(handler)
	servers := []*http.Server{primary}
	errs := make(chan error, 2)
	if options.HTTPSBind != "" {
		secure, err := net.Listen("tcp", options.HTTPSBind)
		if err != nil {
			return fmt.Errorf("bind Control HTTPS: %w", err)
		}
		defer secure.Close()
		server := controlHTTPServer(handler)
		server.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{*options.Certificate},
		}
		servers = append(servers, server)
		go func() { errs <- server.ServeTLS(secure, "", "") }()
		log.Printf("Control HTTPS listening on %s", secure.Addr())
	}
	go func() { errs <- primary.Serve(listener) }()
	log.Printf("Control HTTP listening on %s", listener.Addr())
	ready()

	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, server := range servers {
		if shutdownErr := server.Shutdown(shutdown); shutdownErr != nil {
			_ = server.Close()
			err = errors.Join(err, shutdownErr)
		}
	}
	return err
}

func controlHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}
