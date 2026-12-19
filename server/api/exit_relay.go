package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/yhan-sun/p2wlan/server/database"
)

func (s *Server) issueExitRelayTicket(w http.ResponseWriter, r *http.Request, req exitRequest) error {
	var input struct {
		Audience string `json:"audience"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return database.ErrExitInvalid
	}
	descriptor := s.relayCatalog.LookupByAudience(strings.TrimSpace(input.Audience))
	if descriptor == nil {
		return database.ErrExitUnavailable
	}
	if s.relayTicketSigner == nil || s.relayRevocationFeedToken == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error_code": "exit_relay_unavailable"})
		return nil
	}
	ticket, err := s.db.IssueExitRelayTicket(r.Context(), req.session, r.PathValue("grant"),
		func(scope string, deadline time.Time) (database.ExitRelayTicket, error) {
			token, expires, jti, err := s.relayTicketSigner.SignExitTicket(
				req.session.DeviceID, req.session.CredentialID, scope,
				descriptor.Audience, descriptor.Region, time.Now(), deadline)
			return database.ExitRelayTicket{Token: token, JTI: jti, ExpiresAt: expires}, err
		})
	if err != nil {
		return err
	}
	writeExitJSON(w, r, map[string]any{
		"ticket": ticket.Token, "expires_at": ticket.ExpiresAt,
		"audience": descriptor.Audience, "region": descriptor.Region,
	})
	return nil
}
