package database

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	exitTicketSeconds      = 60
	maxExitTicketsPerGrant = 24
)

type ExitRelayTicket struct {
	Token     string
	JTI       string
	ExpiresAt int64
}

// IssueExitRelayTicket validates membership and stores the signed ticket's
// revocation identity before delivering it. sign must only perform local
// signing and must not call the database, a network, or a remote signer.
func (db *DB) IssueExitRelayTicket(ctx context.Context, s ExitDeviceSession, id string,
	sign func(scope string, deadline time.Time) (ExitRelayTicket, error)) (ExitRelayTicket, error) {
	tx, err := db.beginExitWrite(ctx)
	if err != nil {
		return ExitRelayTicket{}, err
	}
	defer tx.Rollback()
	var deadline, now int64
	err = tx.QueryRowContext(ctx, `SELECT min(ticket_until,unixepoch()+?),unixepoch()
		FROM active_exit_grants WHERE id=? AND `+exitGrantMembership,
		exitTicketSeconds, id, s.DeviceID, s.CredentialID, s.RegistrationSeq, s.DeviceID, s.CredentialID, s.RegistrationSeq).Scan(&deadline, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return ExitRelayTicket{}, ErrExitUnavailable
	}
	if err != nil {
		return ExitRelayTicket{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM exit_relay_tickets WHERE grant_id=? AND expires_at<=?`, id, now); err != nil {
		return ExitRelayTicket{}, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM exit_relay_tickets WHERE grant_id=?`, id).Scan(&count); err != nil {
		return ExitRelayTicket{}, err
	}
	if count >= maxExitTicketsPerGrant {
		return ExitRelayTicket{}, ErrExitCapacity
	}
	ticket, err := sign("exit-v1:"+id, time.Unix(deadline, 0))
	if err != nil {
		return ExitRelayTicket{}, err
	}
	if ticket.ExpiresAt <= now || ticket.ExpiresAt > deadline || ticket.JTI == "" {
		return ExitRelayTicket{}, ErrExitInvalid
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exit_relay_tickets(jti,grant_id,expires_at) VALUES(?,?,?)`,
		ticket.JTI, id, ticket.ExpiresAt); err != nil {
		return ExitRelayTicket{}, err
	}
	if err := tx.Commit(); err != nil {
		return ExitRelayTicket{}, err
	}
	return ticket, nil
}
