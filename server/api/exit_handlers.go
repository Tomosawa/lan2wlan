package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/yhan-sun/p2wlan/server/auth"
	"github.com/yhan-sun/p2wlan/server/database"
)

type exitPasswordBudget struct {
	mu       sync.Mutex
	reset    time.Time
	attempts map[string]int
	inFlight chan struct{}
}

func (b *exitPasswordBudget) acquire(userID string) bool {
	select {
	case b.inFlight <- struct{}{}:
	default:
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if !now.Before(b.reset) {
		clear(b.attempts)
		b.reset = now.Add(time.Minute)
	}
	attempts, exists := b.attempts[userID]
	if attempts >= 12 || (!exists && len(b.attempts) >= 4096) {
		b.release()
		return false
	}
	b.attempts[userID] = attempts + 1
	return true
}

func (b *exitPasswordBudget) release() {
	<-b.inFlight
}

type exitRequest struct {
	session database.ExitDeviceSession
	userID  string
}

type exitHandler func(http.ResponseWriter, *http.Request, exitRequest) error

func (s *Server) RegisterExitRoutes(mux *http.ServeMux) {
	budget := &exitPasswordBudget{attempts: make(map[string]int), inFlight: make(chan struct{}, 8)}
	routes := map[string]exitHandler{
		"GET /api/v1/exit-nodes":                        s.listExitNodes,
		"PUT /api/v1/exit-nodes/self":                   s.publishExitNode(budget),
		"POST /api/v1/exit-nodes/self/renew":            s.renewExitNode,
		"DELETE /api/v1/exit-nodes/self":                s.withdrawExitNode,
		"POST /api/v1/exit-nodes/{gateway}/grants":      s.connectExitNode(budget),
		"GET /api/v1/exit-grants":                       s.listExitGrants,
		"POST /api/v1/exit-grants/{grant}/renew":        s.renewExitGrant,
		"DELETE /api/v1/exit-grants/{grant}":            s.revokeExitGrant,
		"POST /api/v1/exit-grants/{grant}/relay-ticket": s.issueExitRelayTicket,
		"GET /api/v1/exit-grants/{grant}/direct":        s.exitDirectAddress,
		"PUT /api/v1/exit-grants/{grant}/direct":        s.exitDirectAddress,
	}
	for pattern, handler := range routes {
		mux.HandleFunc(pattern, auth.RequireDeviceAuth(s.db)(
			s.RequireCurrentDeviceRegistrationSession(serveExitRequest(handler))))
	}
}

func (s *Server) exitDirectAddress(w http.ResponseWriter, r *http.Request, req exitRequest) error {
	var address *string
	if r.Method == http.MethodPut {
		var input struct {
			Address *string `json:"address"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil || input.Address == nil || decoder.Decode(&struct{}{}) != io.EOF {
			return database.ErrExitInvalid
		}
		address = input.Address
	}
	peer, err := s.db.ExchangeExitDirectAddress(r.Context(), req.session, r.PathValue("grant"), address)
	if err != nil {
		return err
	}
	writeExitJSON(w, r, peer)
	return nil
}

func serveExitRequest(handler exitHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		claims, err := auth.GetDeviceClaims(r.Context())
		if err != nil {
			writeExitError(w, database.ErrExitForbidden)
			return
		}
		seq, _ := currentRequestRegistrationSequence(r)
		req := exitRequest{session: database.ExitDeviceSession{
			DeviceID: claims.DeviceID, CredentialID: claims.CredentialID, RegistrationSeq: seq,
		}, userID: claims.UserID}
		if err := handler(w, r, req); err != nil {
			writeExitError(w, err)
		}
	}
}

func (s *Server) listExitNodes(w http.ResponseWriter, r *http.Request, req exitRequest) error {
	after := r.URL.Query().Get("after")
	if len(after) > 128 {
		return database.ErrExitInvalid
	}
	catalog, err := s.db.ListExitNodes(r.Context(), req.session, after)
	if err != nil {
		return err
	}
	writeExitJSON(w, r, catalog)
	return nil
}

func (s *Server) publishExitNode(budget *exitPasswordBudget) exitHandler {
	return func(w http.ResponseWriter, r *http.Request, req exitRequest) error {
		password, err := readExitPassword(w, r)
		if err != nil {
			return err
		}
		if !budget.acquire(req.userID) {
			rateLimitExit(w)
			return nil
		}
		defer budget.release()
		return finishExitMutation(w, s.db.PublishExitNode(r.Context(), req.session, password))
	}
}

func (s *Server) connectExitNode(budget *exitPasswordBudget) exitHandler {
	return func(w http.ResponseWriter, r *http.Request, req exitRequest) error {
		gateway := r.PathValue("gateway")
		if gateway == "" || len(gateway) > 128 {
			return database.ErrExitInvalid
		}
		password, err := readExitPassword(w, r)
		if err != nil {
			return err
		}
		if !budget.acquire(req.userID) {
			rateLimitExit(w)
			return nil
		}
		defer budget.release()
		g, err := s.db.CreateExitGrant(r.Context(), req.session, gateway, password)
		if err != nil {
			return err
		}
		writeExitJSON(w, r, g)
		return nil
	}
}

func readExitPassword(w http.ResponseWriter, r *http.Request) (string, error) {
	var input *struct {
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input == nil || decoder.Decode(&struct{}{}) != io.EOF {
		return "", database.ErrExitInvalid
	}
	return input.Password, nil
}

func (s *Server) renewExitNode(w http.ResponseWriter, r *http.Request, req exitRequest) error {
	return finishExitMutation(w, s.db.RenewExitNode(r.Context(), req.session))
}

func (s *Server) withdrawExitNode(w http.ResponseWriter, r *http.Request, req exitRequest) error {
	return finishExitMutation(w, s.db.WithdrawExitNode(r.Context(), req.session))
}

func (s *Server) listExitGrants(w http.ResponseWriter, r *http.Request, req exitRequest) error {
	grants, err := s.db.ListExitGrants(r.Context(), req.session)
	if err != nil {
		return err
	}
	writeExitJSON(w, r, map[string]any{"grants": grants})
	return nil
}

func (s *Server) renewExitGrant(w http.ResponseWriter, r *http.Request, req exitRequest) error {
	g, err := s.db.RenewExitGrant(r.Context(), req.session, r.PathValue("grant"))
	if err != nil {
		return err
	}
	writeExitJSON(w, r, g)
	return nil
}

func (s *Server) revokeExitGrant(w http.ResponseWriter, r *http.Request, req exitRequest) error {
	return finishExitMutation(w, s.db.RevokeExitGrant(r.Context(), req.session, r.PathValue("grant")))
}

func finishExitMutation(w http.ResponseWriter, err error) error {
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
	}
	return err
}

func writeExitJSON(w http.ResponseWriter, r *http.Request, value any) {
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, value)
}

func rateLimitExit(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error_code": "exit_rate_limited"})
}

func writeExitError(w http.ResponseWriter, err error) {
	if writeRegistrationSessionConflict(w, err) {
		return
	}
	status, code := http.StatusInternalServerError, "exit_internal"
	switch {
	case errors.Is(err, database.ErrExitInvalid):
		status, code = http.StatusBadRequest, "exit_invalid"
	case errors.Is(err, database.ErrExitForbidden):
		status, code = http.StatusForbidden, "exit_forbidden"
	case errors.Is(err, database.ErrExitPassword):
		status, code = http.StatusForbidden, "exit_password_required_or_incorrect"
	case errors.Is(err, database.ErrExitUnavailable):
		status, code = http.StatusNotFound, "exit_unavailable"
	case errors.Is(err, database.ErrExitCapacity):
		status, code = http.StatusConflict, "exit_capacity"
	}
	writeJSON(w, status, map[string]string{"error_code": code})
}
