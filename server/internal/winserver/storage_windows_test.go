package winserver

import (
	"path/filepath"
	"testing"
)

func TestMaintenanceLockFencesConcurrentOperations(t *testing.T) {
	root := t.TempDir()
	unlock, err := Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	other := make(chan error, 1)
	go func() {
		closeLock, err := Lock(root)
		if err == nil {
			closeLock()
		}
		other <- err
	}()
	err = <-other
	unlock()
	if err == nil {
		t.Fatal("simultaneous operation acquired the maintenance lock")
	}
	unlock, err = Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
}

func TestConfigurationReplacementPublishesWholeRevision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	cfg := Config{Settings: DefaultSettings()}
	if err := WriteJSON(path, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Revision++
	cfg.HTTPPort = 28080
	if err := WriteJSON(path, cfg); err != nil {
		t.Fatal(err)
	}
	var stored Config
	if err := ReadJSON(path, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Settings != cfg.Settings {
		t.Fatalf("stored settings %+v, want %+v", stored.Settings, cfg.Settings)
	}
}
