package main

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const transitionTimeout = 27 * time.Second

type servicePair [2]*mgr.Service

var runningBoth = [2]bool{true, true}

func (a deployment) open(allowMissing bool) (pair servicePair, err error) {
	defer func() {
		if err != nil {
			pair.close()
		}
	}()
	for i, spec := range a.specs() {
		service, err := a.scm.OpenService(spec.name)
		if err != nil {
			if allowMissing && errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
				continue
			}
			return pair, fmt.Errorf("open %s: %w", spec.display, err)
		}
		pair[i] = service
		config, err := service.Config()
		if err != nil {
			return pair, err
		}
		if !strings.EqualFold(config.BinaryPathName, syscall.EscapeArg(spec.path)+" --windows-service") ||
			!strings.EqualFold(config.ServiceStartName, spec.account()) {
			return pair, fmt.Errorf("service %s belongs to a different installation", spec.name)
		}
	}
	return pair, nil
}

func (p servicePair) close() {
	for _, service := range p {
		if service != nil {
			_ = service.Close()
		}
	}
}

func (p servicePair) remove() error {
	if err := p.stop(); err != nil {
		return err
	}
	var result error
	for _, service := range p {
		if service != nil {
			result = errors.Join(result, service.Delete())
		}
	}
	return result
}

func (p servicePair) snapshot() (running [2]bool, err error) {
	for i, service := range p {
		state, err := waitService(service, 0)
		if err != nil {
			return running, err
		}
		running[i] = state == svc.Running
	}
	return running, nil
}

func (p servicePair) stop() error {
	for i := len(p) - 1; i >= 0; i-- {
		service := p[i]
		if service == nil {
			continue
		}
		state, err := waitService(service, 0)
		if err != nil {
			return err
		}
		if state == svc.Running {
			if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return fmt.Errorf("stop %s: %w", service.Name, err)
			}
			if _, err := waitService(service, svc.Stopped); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p servicePair) start(running [2]bool) error {
	for i, service := range p {
		if !running[i] {
			continue
		}
		state, err := waitService(service, 0)
		if err != nil {
			return err
		}
		if state == svc.Stopped {
			if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return fmt.Errorf("start %s: %w", service.Name, err)
			}
			if _, err := waitService(service, svc.Running); err != nil {
				return err
			}
		}
	}
	return nil
}

// A zero desired state waits for a stable state in either direction.
func waitService(service *mgr.Service, desired svc.State) (svc.State, error) {
	deadline := time.Now().Add(transitionTimeout)
	for {
		status, err := service.Query()
		if err != nil {
			return 0, err
		}
		if desired == 0 && (status.State == svc.Running || status.State == svc.Stopped) || status.State == desired {
			return status.State, nil
		}
		if desired == svc.Running && status.State == svc.Stopped {
			return status.State, fmt.Errorf("%s startup failed (SCM %d/%d). See Windows Application events",
				service.Name, status.Win32ExitCode, status.ServiceSpecificExitCode)
		}
		if !time.Now().Before(deadline) {
			return status.State, fmt.Errorf("%s did not reach the requested state before timeout", service.Name)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func registerEventSource(name string) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\"+name, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return errors.Join(
		key.SetExpandStringValue("EventMessageFile", "%SystemRoot%\\System32\\EventCreate.exe"),
		key.SetDWordValue("TypesSupported", eventlog.Error),
	)
}

func setAutomatic(service *mgr.Service) error {
	cfg, err := service.Config()
	if err != nil {
		return err
	}
	cfg.StartType = mgr.StartAutomatic
	cfg.ErrorControl = mgr.ErrorNormal
	cfg.DelayedAutoStart = true
	if err := service.UpdateConfig(cfg); err != nil {
		return err
	}
	return service.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.NoAction},
	}, 86400)
}
