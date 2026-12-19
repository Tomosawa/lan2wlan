package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/yhan-sun/p2wlan/server/internal/winserver"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("expected install, remove, settings, apply, start, stop, or admin-token")
	}
	root, err := winserver.Root()
	if err != nil {
		return err
	}
	if err := winserver.EnsureRoot(root); err != nil {
		return err
	}
	unlock, err := winserver.Lock(root)
	if err != nil {
		return err
	}
	defer unlock()

	switch args[0] {
	case "settings":
		cfg, err := winserver.ReadConfig(root)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(cfg.Settings)
	case "admin-token":
		id, err := winserver.ControlCredentials(root)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, id.Admin)
		return err
	}

	executable, err := os.Executable()
	if err != nil {
		return err
	}
	services, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer services.Disconnect()
	app := deployment{root: root, binDir: filepath.Dir(executable), scm: services}
	switch args[0] {
	case "install":
		return app.install()
	case "remove":
		return app.remove()
	case "apply", "start", "stop":
		return app.manage(args[0])
	default:
		return errors.New("unknown management command")
	}
}

type deployment struct {
	root   string
	binDir string
	scm    *mgr.Mgr
}

func (a deployment) specs() [2]spec {
	return [2]spec{
		{winserver.ControlService, "lan2wlan Server Control", filepath.Join(a.binDir, "p2wlan-control.exe"), nil},
		{winserver.RelayService, "lan2wlan Server Relay", filepath.Join(a.binDir, "p2wlan-relay.exe"), []string{winserver.ControlService}},
	}
}

type spec struct {
	name         string
	display      string
	path         string
	dependencies []string
}

func (s spec) account() string {
	return "NT SERVICE\\" + s.name
}

func (a deployment) install() (err error) {
	specs := a.specs()
	var pair servicePair
	defer pair.close()
	defer func() {
		if err != nil {
			err = errors.Join(err, pair.remove())
		}
	}()
	for i, spec := range specs {
		service, createErr := a.scm.CreateService(spec.name, spec.path, mgr.Config{
			DisplayName:      spec.display,
			StartType:        mgr.StartManual,
			ErrorControl:     mgr.ErrorNormal,
			Dependencies:     spec.dependencies,
			ServiceStartName: spec.account(),
			SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
		}, "--windows-service")
		if createErr != nil {
			return fmt.Errorf("register %s: %w", spec.display, createErr)
		}
		pair[i] = service
		if err := registerEventSource(spec.name); err != nil {
			return err
		}
	}
	if err := winserver.PrepareDirectories(a.root); err != nil {
		return err
	}
	if err := winserver.Provision(a.root); err != nil {
		return err
	}
	cfg, err := winserver.ReadConfig(a.root)
	if err != nil {
		return err
	}
	if err := pair.startHealthy(cfg, runningBoth); err != nil {
		return err
	}
	for _, service := range pair {
		if err := setAutomatic(service); err != nil {
			return err
		}
	}
	return nil
}

func (a deployment) remove() error {
	pair, err := a.open(true)
	if err != nil {
		return err
	}
	defer pair.close()
	return pair.remove()
}
