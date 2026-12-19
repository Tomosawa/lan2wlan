package main

import (
	"strings"
	"testing"
	"time"

	"github.com/yhan-sun/p2wlan/server/internal/winserver"
)

func TestLocalEditCarriesNewRevisionAndCertificate(t *testing.T) {
	initial := winserver.Config{Settings: winserver.DefaultSettings()}
	edit := winserver.Edit{Settings: initial.Settings}
	edit.RelayPort++
	edit.MetricsPort++
	next, err := prepareEdit(initial, edit)
	if err != nil {
		t.Fatal(err)
	}
	if next.Revision != initial.Revision+1 || next.RelayEndpoint() != "tls://127.0.0.1:18082" {
		t.Fatalf("unexpected next settings: %+v", next.Settings)
	}
	if _, err := next.Certificate(time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareEdit(next, edit); err == nil || !strings.Contains(err.Error(), "another window") {
		t.Fatalf("stale edit was not rejected: %v", err)
	}
}

func TestPublicEditRejectsReusingLocalCertificate(t *testing.T) {
	initial := winserver.Config{Settings: winserver.DefaultSettings()}
	edit := winserver.Edit{Settings: initial.Settings}
	edit.Public = true
	edit.Host = "server.example.test"
	if _, err := prepareEdit(initial, edit); err == nil {
		t.Fatal("public mode was accepted without importing a certificate")
	}
}
