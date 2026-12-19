package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/yhan-sun/p2wlan/server/internal/winserver"
)

func (a deployment) manage(command string) error {
	pair, err := a.open(false)
	if err != nil {
		return err
	}
	defer pair.close()
	switch command {
	case "stop":
		return pair.stop()
	case "start":
		cfg, err := winserver.ReadConfig(a.root)
		if err != nil {
			return err
		}
		previous, err := pair.snapshot()
		if err != nil {
			return err
		}
		if err := pair.startHealthy(cfg, runningBoth); err != nil {
			return errors.Join(err, restoreRunning(pair, previous))
		}
		return nil
	case "apply":
		var edit winserver.Edit
		if err := winserver.Decode(os.Stdin, 16<<10, &edit); err != nil {
			return err
		}
		return a.apply(pair, edit)
	default:
		return errors.New("unknown service operation")
	}
}

func (a deployment) apply(pair servicePair, edit winserver.Edit) error {
	previous, err := winserver.ReadConfig(a.root)
	if err != nil {
		return err
	}
	next, err := prepareEdit(previous, edit)
	if err != nil {
		return err
	}
	running, err := pair.snapshot()
	if err != nil {
		return err
	}
	if err := pair.stop(); err != nil {
		return errors.Join(err, pair.start(running))
	}
	if err := winserver.WriteConfig(a.root, next); err != nil {
		return errors.Join(err, pair.start(running))
	}
	if err := pair.startHealthy(next, runningBoth); err != nil {
		startupErr := fmt.Errorf("new settings failed to start: %w", err)
		if rollbackErr := pair.stop(); rollbackErr != nil {
			return errors.Join(startupErr, fmt.Errorf("could not stop services for rollback: %w", rollbackErr))
		}
		if rollbackErr := winserver.WriteConfig(a.root, previous); rollbackErr != nil {
			return errors.Join(startupErr, fmt.Errorf("could not restore previous settings: %w", rollbackErr))
		}
		if rollbackErr := pair.startHealthy(previous, running); rollbackErr != nil {
			return errors.Join(startupErr, fmt.Errorf("previous settings restored, but services failed to recover: %w", rollbackErr))
		}
		return fmt.Errorf("previous settings and service states restored: %w", startupErr)
	}
	return nil
}

func prepareEdit(previous winserver.Config, edit winserver.Edit) (winserver.Config, error) {
	if edit.Revision != previous.Revision {
		return winserver.Config{}, errors.New("settings changed in another window; reopen settings and try again")
	}
	if !edit.Public {
		edit.Host = "localhost"
	}
	if err := edit.Validate(); err != nil {
		return winserver.Config{}, err
	}
	edit.Revision++
	next := winserver.Config{Settings: edit.Settings}
	if !edit.Public {
		err := next.SetLoopbackCertificate()
		return next, err
	}
	if edit.CertificateFile == "" && edit.PrivateKeyFile == "" && previous.Public {
		next.CertPEM, next.KeyPEM = previous.CertPEM, previous.KeyPEM
	} else {
		var err error
		next.CertPEM, err = readPEM(edit.CertificateFile)
		if err != nil {
			return winserver.Config{}, fmt.Errorf("certificate chain: %w", err)
		}
		next.KeyPEM, err = readPEM(edit.PrivateKeyFile)
		if err != nil {
			return winserver.Config{}, fmt.Errorf("private key: %w", err)
		}
	}
	err := next.CheckCertificate()
	return next, err
}

func readPEM(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("select both PEM files")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > winserver.MaxPEM {
		return nil, errors.New("select a PEM file no larger than 256 KiB")
	}
	contents, err := io.ReadAll(io.LimitReader(file, winserver.MaxPEM+1))
	if len(contents) > winserver.MaxPEM {
		return nil, errors.New("PEM file exceeds 256 KiB")
	}
	return contents, err
}

func restoreRunning(pair servicePair, running [2]bool) error {
	if err := pair.stop(); err != nil {
		return err
	}
	return pair.start(running)
}

func (p servicePair) startHealthy(cfg winserver.Config, running [2]bool) error {
	if err := p.start(running); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if running[0] {
		if err := waitHTTP(ctx, "http://"+winserver.Loopback(cfg.HTTPPort)+"/health", nil); err != nil {
			return fmt.Errorf("Control health check: %w", err)
		}
		if cfg.Public {
			pair, err := cfg.Certificate(time.Now())
			if err != nil {
				return err
			}
			pin := &tls.Config{
				ServerName: cfg.Host,
				MinVersion: tls.VersionTLS12,
				// The configuration validates the hostname and date. This local probe
				// compares the actual peer leaf to the configured certificate.
				InsecureSkipVerify: true,
				VerifyConnection: func(state tls.ConnectionState) error {
					if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, pair.Leaf.Raw) {
						return errors.New("Control served a different certificate")
					}
					return nil
				},
			}
			if err := waitHTTP(ctx, "https://"+winserver.Loopback(cfg.HTTPSPort)+"/health", pin); err != nil {
				return fmt.Errorf("Control HTTPS check: %w", err)
			}
		}
	}
	if running[1] {
		if err := waitHTTP(ctx, "http://"+winserver.Loopback(cfg.MetricsPort)+"/readyz", nil); err != nil {
			return fmt.Errorf("Relay readiness check: %w", err)
		}
	}
	return nil
}

func waitHTTP(ctx context.Context, url string, tlsConfig *tls.Config) error {
	transport := &http.Transport{DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, TLSClientConfig: tlsConfig}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		var result error
		resp, err := client.Do(req)
		if err != nil {
			result = err
		} else {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			result = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		select {
		case <-ctx.Done():
			return result
		case <-ticker.C:
		}
	}
}
