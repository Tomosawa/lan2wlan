package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const (
	exitNodeTTL     = 30
	exitGrantTTL    = 180
	exitCatalogPage = 64
	maxExitClients  = 16
)

var (
	ErrExitInvalid     = errors.New("invalid exit input")
	ErrExitForbidden   = errors.New("exit action not authorized")
	ErrExitUnavailable = errors.New("exit no longer available")
	ErrExitPassword    = errors.New("exit password required or incorrect")
	ErrExitCapacity    = errors.New("exit is at capacity")
)

type ExitDeviceSession struct {
	DeviceID, CredentialID string
	RegistrationSeq        int64
}

type ExitNode struct {
	DeviceID         string `json:"device_id"`
	Name             string `json:"name"`
	RequiresPassword bool   `json:"requires_password"`
	Remaining        int64  `json:"remaining_seconds"`
}

type ExitCatalog struct {
	Nodes []ExitNode `json:"nodes"`
	Next  string     `json:"next,omitempty"`
}

func migrateExitNodes(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(fmt.Sprintf(`
	CREATE TABLE IF NOT EXISTS exit_nodes (
		device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
		credential_id TEXT NOT NULL,
		registration_seq INTEGER NOT NULL,
		revision TEXT NOT NULL,
		password_hash TEXT NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS exit_grants (
		id TEXT PRIMARY KEY,
		gateway_id TEXT NOT NULL REFERENCES exit_nodes(device_id) ON DELETE CASCADE,
		gateway_revision TEXT NOT NULL,
		client_id TEXT NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,
		client_credential_id TEXT NOT NULL,
		client_registration_seq INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS exit_grants_by_gateway ON exit_grants(gateway_id);
	CREATE TABLE IF NOT EXISTS exit_direct_addresses (
		grant_id TEXT NOT NULL REFERENCES exit_grants(id) ON DELETE CASCADE ON UPDATE CASCADE,
		owner_scope TEXT NOT NULL,
		device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
		address TEXT NOT NULL,
		expires_at INTEGER NOT NULL,
		PRIMARY KEY(grant_id,device_id)
	);
	CREATE TABLE IF NOT EXISTS exit_relay_tickets (
		jti TEXT PRIMARY KEY,
		grant_id TEXT NOT NULL REFERENCES exit_grants(id) ON DELETE CASCADE,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS exit_relay_tickets_by_grant ON exit_relay_tickets(grant_id);
	CREATE TRIGGER IF NOT EXISTS revoke_exit_grant_tickets BEFORE DELETE ON exit_grants BEGIN
		INSERT OR IGNORE INTO relay_revocations(kind,value,created_at)
			SELECT 'jti',jti,unixepoch() FROM exit_relay_tickets
			WHERE grant_id=OLD.id AND expires_at>unixepoch();
	END;
	CREATE TRIGGER IF NOT EXISTS replace_exit_grant_tickets BEFORE UPDATE OF id ON exit_grants
	WHEN OLD.id!=NEW.id BEGIN
		INSERT OR IGNORE INTO relay_revocations(kind,value,created_at)
			SELECT 'jti',jti,unixepoch() FROM exit_relay_tickets
			WHERE grant_id=OLD.id AND expires_at>unixepoch();
		DELETE FROM exit_relay_tickets WHERE grant_id=OLD.id;
	END;
	CREATE TRIGGER IF NOT EXISTS revoke_replaced_exit_sessions AFTER UPDATE OF registration_seq ON devices
	WHEN OLD.registration_seq!=NEW.registration_seq BEGIN
		DELETE FROM exit_nodes WHERE device_id=NEW.id;
		DELETE FROM exit_grants WHERE client_id=NEW.id;
	END;
	DROP VIEW IF EXISTS active_exit_grants;
	DROP VIEW IF EXISTS ready_exit_nodes;
	CREATE VIEW ready_exit_nodes AS
		SELECT x.*,d.device_name,d.public_key,d.ed25519_public_key,
			c.expires_at AS credential_expires_at,
			min(x.expires_at,c.expires_at,d.last_seen+%d) AS until_at
		FROM exit_nodes x
		JOIN devices d ON d.id=x.device_id AND d.registration_seq=x.registration_seq
		JOIN device_credentials c ON c.id=x.credential_id AND c.device_id=d.id
		WHERE d.network_id='default' AND d.platform IN ('windows','macos') AND d.online=1
			AND c.revoked=0 AND min(x.expires_at,c.expires_at,d.last_seen+%d)>unixepoch();
	CREATE VIEW active_exit_grants AS
		SELECT g.*,x.credential_id AS gateway_credential_id,
			x.registration_seq AS gateway_seq,x.public_key AS gateway_key,
			x.ed25519_public_key AS gateway_identity,d.public_key AS client_key,
			d.ed25519_public_key AS client_identity,
			min(g.expires_at,c.expires_at,x.credential_expires_at) AS ticket_until,
			min(g.expires_at,c.expires_at,x.until_at,d.last_seen+%d) AS until_at
		FROM exit_grants g
		JOIN ready_exit_nodes x ON x.device_id=g.gateway_id AND x.revision=g.gateway_revision
		JOIN devices d ON d.id=g.client_id AND d.registration_seq=g.client_registration_seq
		JOIN device_credentials c ON c.id=g.client_credential_id AND c.device_id=d.id
		WHERE d.network_id='default' AND d.online=1 AND c.revoked=0
			AND min(g.expires_at,c.expires_at,x.until_at,d.last_seen+%d)>unixepoch();
	`, DeviceOnlineTTL, DeviceOnlineTTL, DeviceOnlineTTL, DeviceOnlineTTL))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) beginExitWrite(ctx context.Context) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	// Acquire SQLite's write reservation before reading the policy snapshot.
	if _, err := tx.ExecContext(ctx, `UPDATE exit_nodes SET expires_at=expires_at WHERE 0`); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

type exitActor struct {
	platform string
	online   bool
}

func desktopExitPlatform(platform string) bool {
	return platform == "windows" || platform == "macos"
}

func loadExitActor(ctx context.Context, tx *sql.Tx, s ExitDeviceSession) (exitActor, error) {
	var actor exitActor
	var seq int64
	err := tx.QueryRowContext(ctx, `SELECT d.platform,d.registration_seq,
		d.online=1 AND d.last_seen+?>unixepoch()
		FROM devices d JOIN device_credentials c ON c.device_id=d.id
		WHERE d.id=? AND c.id=? AND c.revoked=0 AND c.expires_at>unixepoch()
			AND d.network_id='default' AND d.registration_incarnation>0`,
		DeviceOnlineTTL, s.DeviceID, s.CredentialID).Scan(&actor.platform, &seq, &actor.online)
	if errors.Is(err, sql.ErrNoRows) {
		return actor, ErrExitForbidden
	}
	if err == nil && (s.RegistrationSeq <= 0 || s.RegistrationSeq != seq) {
		return actor, &RegistrationSessionConflictError{CurrentSequence: seq}
	}
	return actor, err
}

func exitPasswordHash(password string) (string, error) {
	if password == "" {
		return "", nil
	}
	if !validExitPassword(password) {
		return "", ErrExitInvalid
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hash), err
}

func validExitPassword(password string) bool {
	return len(password) <= 72 && utf8.ValidString(password)
}

func (db *DB) PublishExitNode(ctx context.Context, s ExitDeviceSession, password string) error {
	hash, err := exitPasswordHash(password)
	if err != nil {
		return err
	}
	revision, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	tx, err := db.beginExitWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	actor, err := loadExitActor(ctx, tx, s)
	if err != nil {
		return err
	}
	if !desktopExitPlatform(actor.platform) || !actor.online {
		return ErrExitForbidden
	}
	// Replace, rather than renew, on an explicit publication or password change.
	// Dropping the old revision atomically invalidates all earlier authorizations.
	if _, err := tx.ExecContext(ctx, `DELETE FROM exit_nodes WHERE device_id=?`, s.DeviceID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exit_nodes
		(device_id,credential_id,registration_seq,revision,password_hash,expires_at)
		VALUES(?,?,?,?,?,unixepoch()+?)`,
		s.DeviceID, s.CredentialID, s.RegistrationSeq, revision.String(), hash, exitNodeTTL); err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) RenewExitNode(ctx context.Context, s ExitDeviceSession) error {
	return db.updateExitNode(ctx, s, `UPDATE exit_nodes SET expires_at=unixepoch()+?
		WHERE device_id=? AND credential_id=? AND registration_seq=?`, true,
		exitNodeTTL, s.DeviceID, s.CredentialID, s.RegistrationSeq)
}

func (db *DB) WithdrawExitNode(ctx context.Context, s ExitDeviceSession) error {
	return db.updateExitNode(ctx, s, `DELETE FROM exit_nodes
		WHERE device_id=? AND credential_id=? AND registration_seq=?`, false,
		s.DeviceID, s.CredentialID, s.RegistrationSeq)
}

func (db *DB) updateExitNode(ctx context.Context, s ExitDeviceSession, query string, requireOnline bool, args ...any) error {
	tx, err := db.beginExitWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	actor, err := loadExitActor(ctx, tx, s)
	if err != nil {
		return err
	}
	if !desktopExitPlatform(actor.platform) || requireOnline && !actor.online {
		return ErrExitForbidden
	}
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if requireOnline && count != 1 {
		return ErrExitUnavailable
	}
	return tx.Commit()
}

func (db *DB) ListExitNodes(ctx context.Context, s ExitDeviceSession, after string) (ExitCatalog, error) {
	catalog := ExitCatalog{Nodes: make([]ExitNode, 0, exitCatalogPage)}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return catalog, err
	}
	defer tx.Rollback()
	if _, err := loadExitActor(ctx, tx, s); err != nil {
		return catalog, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT device_id,device_name,password_hash!='',until_at-unixepoch()
		FROM ready_exit_nodes WHERE device_id>? AND device_id!=?
		ORDER BY device_id LIMIT ?`, after, s.DeviceID, exitCatalogPage+1)
	if err != nil {
		return catalog, err
	}
	defer rows.Close()
	for rows.Next() {
		var node ExitNode
		if err := rows.Scan(&node.DeviceID, &node.Name, &node.RequiresPassword, &node.Remaining); err != nil {
			return catalog, err
		}
		if len(catalog.Nodes) == exitCatalogPage {
			catalog.Next = catalog.Nodes[exitCatalogPage-1].DeviceID
			break
		}
		catalog.Nodes = append(catalog.Nodes, node)
	}
	return catalog, rows.Err()
}
