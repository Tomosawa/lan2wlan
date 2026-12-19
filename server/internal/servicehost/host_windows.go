package servicehost

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/yhan-sun/p2wlan/server/internal/winserver"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

type handler struct {
	role   string
	events *eventlog.Log
	serve  Serve
}

func runService(role string, serve Serve) error {
	name := winserver.ControlService
	if role == "relay" {
		name = winserver.RelayService
	}
	events, err := eventlog.Open(name)
	if err != nil {
		return fmt.Errorf("open Windows Application event log: %w", err)
	}
	defer events.Close()
	return svc.Run(name, handler{role, events, serve})
}

func (h handler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	result := make(chan error, 1)
	status := svc.Status{State: svc.StartPending, CheckPoint: 1, WaitHint: 30000}
	changes <- status
	timer := time.NewTimer(25 * time.Second)
	defer timer.Stop()
	var deadline <-chan time.Time = timer.C
	go func() { result <- h.start(ctx, func() { close(ready) }) }()
	for {
		select {
		case <-ready:
			ready = nil
			if status.State == svc.StartPending {
				timer.Stop()
				deadline = nil
				status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				changes <- status
			}
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				changes <- status
			case svc.Stop, svc.Shutdown:
				if status.State != svc.StopPending {
					status = svc.Status{State: svc.StopPending, CheckPoint: 1, WaitHint: 25000}
					changes <- status
					cancel()
					timer.Reset(20 * time.Second)
					deadline = timer.C
				}
			}
		case err := <-result:
			if err == nil && status.State == svc.StopPending {
				return false, 0
			}
			if err == nil {
				err = errors.New("server exited before SCM requested a stop")
			}
			_ = h.events.Error(1, err.Error())
			return true, 1
		case <-deadline:
			_ = h.events.Error(1, fmt.Sprintf("server lifecycle timeout in SCM state %d", status.State))
			return true, 2
		}
	}
}

func (h handler) start(ctx context.Context, ready func()) error {
	root, err := winserver.Root()
	if err != nil {
		return err
	}
	cfg, err := winserver.ReadConfig(root)
	if err != nil {
		return fmt.Errorf("load server settings: %w", err)
	}
	cert, err := cfg.Certificate(time.Now())
	if err != nil {
		return err
	}
	if err := cfg.SetEnvironment(root, h.role); err != nil {
		return fmt.Errorf("load service identity: %w", err)
	}
	return h.serve(ctx, Options{HTTPSBind: cfg.HTTPSBind(), Certificate: cert}, ready)
}
