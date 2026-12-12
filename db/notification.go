package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/wachanga173/wachangasecurity/notify"
)

// This file is the IM push channel configuration and event layer. Delivery task claiming and status transitions are in
// db/notification_delivery.go.
//
// Two invariants to keep when modifying this file:
//
//  1. The vulnerability writing transaction (RecordFindingTx) only calls InsertNotificationEventTx for a blind insert,
//     does not read any notification-related tables, and does no filter matching. Any read operation introduced here
//     could pollute or even abort the vulnerability write transaction due to user-configured wrong filter conditions.
//  2. Filter matching never errors: malformed configuration is always treated as "hit" (see notify.Match). Better to
//     over-push than miss a push.

// ErrNotificationChannelNotFound channel does not exist.
var ErrNotificationChannelNotFound = errors.New("notification channel not found")

// Delivery status.
const (
	NotifyStatePending = "pending" // pending
	NotifyStateSending = "sending" // claimed by a dispatcher, lease not expired
	NotifyStateSent    = "sent"    // delivered
	NotifyStateFailed  = "failed"  // retries exhausted or permanent failure, can be manually re-sent
	NotifyStateSkipped = "skipped" // channel disabled, no longer sending
)

// Push mode.
const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

// ValidNotifyMode whitelist validates push mode (same as findings.status: no DB CHECK,
// for easier future extension).
func ValidNotifyMode(m string) bool {
	return m == NotifyModeRealtime || m == NotifyModeDigest
}

// NotificationChannel is a channel instance config. Config and Filter keep raw JSON,
// parsing delegated to notify package — db layer doesn't understand their field meanings.
type NotificationChannel struct {
	ID     int64           `json:"id"`
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Mode   string          `json:"mode"`
	Config json.RawMessage `json:"config"`
	Filter json.RawMessage `json:"filter"`
	// Enabled uses a pointer to distinguish "field not passed" from "explicitly false" —
	// frontend toggle controls only submit changed fields.
	Enabled    *bool     `json:"enabled,omitempty"`
	RatePerMin int       `json:"rate_per_min"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// NotificationChannelType is a channel type definition (metadata for UI, not a channel instance).
type NotificationChannelType struct {
	ID                int64           `json:"id"`
	Kind              string          `json:"kind"`
	Label             string          `json:"label"`
	Description       string          `json:"description"`
	Region            string          `json:"region"`
	Enabled           bool            `json:"enabled"`
	Builtin           bool            `json:"builtin"`
	DefaultRatePerMin int             `json:"default_rate_per_min"`
	SecretKeys        json.RawMessage `json:"secret_keys"`
	FieldDefs         json.RawMessage `json:"field_defs"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

// ListNotificationChannelTypes returns all channel type definitions, ordered by kind.
func (d *DB) ListNotificationChannelTypes(ctx context.Context) ([]*NotificationChannelType, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, kind, label, description, region, enabled, builtin, default_rate_per_min, secret_keys, field_defs, created_at, updated_at FROM notification_channel_types ORDER BY kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*NotificationChannelType
	for rows.Next() {
		var ct NotificationChannelType
		if err := rows.Scan(&ct.ID, &ct.Kind, &ct.Label, &ct.Description, &ct.Region, &ct.Enabled, &ct.Builtin, &ct.DefaultRatePerMin, &ct.SecretKeys, &ct.FieldDefs, &ct.CreatedAt, &ct.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &ct)
	}
	return out, nil
}

// GetNotificationChannelType returns a channel type by kind.
func (d *DB) GetNotificationChannelType(ctx context.Context, kind string) (*NotificationChannelType, error) {
	var ct NotificationChannelType
	err := d.QueryRowContext(ctx, `SELECT id, kind, label, description, region, enabled, builtin, default_rate_per_min, secret_keys, field_defs, created_at, updated_at FROM notification_channel_types WHERE kind = $1`, kind).Scan(&ct.ID, &ct.Kind, &ct.Label, &ct.Description, &ct.Region, &ct.Enabled, &ct.Builtin, &ct.DefaultRatePerMin, &ct.SecretKeys, &ct.FieldDefs, &ct.CreatedAt, &ct.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &ct, nil
}

// UpsertNotificationChannelType inserts or updates a channel type definition.
func (d *DB) UpsertNotificationChannelType(ctx context.Context, ct *NotificationChannelType) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx, `
		INSERT INTO notification_channel_types (kind, label, description, region, enabled, builtin, default_rate_per_min, secret_keys, field_defs)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (kind) DO UPDATE SET
			label = EXCLUDED.label,
			description = EXCLUDED.description,
			region = EXCLUDED.region,
			enabled = EXCLUDED.enabled,
			builtin = EXCLUDED.builtin,
			default_rate_per_min = EXCLUDED.default_rate_per_min,
			secret_keys = EXCLUDED.secret_keys,
			field_defs = EXCLUDED.field_defs,
			updated_at = now()
		RETURNING id
	`, ct.Kind, ct.Label, ct.Description, ct.Region, ct.Enabled, ct.Builtin, ct.DefaultRatePerMin, ct.SecretKeys, ct.FieldDefs).Scan(&id)
	return id, err
}

// DeleteNotificationChannelType deletes a channel type (only non-builtin).
func (d *DB) DeleteNotificationChannelType(ctx context.Context, kind string) error {
	_, err := d.ExecContext(ctx, `DELETE FROM notification_channel_types WHERE kind = $1 AND builtin = false`, kind)
	return err
}

// IsEnabled returns whether channel is enabled; if Enabled is nil (not loaded), treat as enabled.
func (c *NotificationChannel) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

// NotificationEvent is one event fact.
type NotificationEvent struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	FindingID int64           `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

const notificationChannelCols = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`

func scanNotificationChannel(sc interface{ Scan(...any) error }) (*NotificationChannel, error) {
	var c NotificationChannel
	var enabled bool
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &enabled, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Enabled = &enabled
	return &c, nil
}

// ListNotificationChannels returns all channel instances, enabled first, then by id.
// Sort in SQL so UI and dispatcher see same stable order.
func (d *DB) ListNotificationChannels(ctx context.Context) ([]*NotificationChannel, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels
ORDER BY enabled DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		c, err := scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NotificationChannelByID gets a single channel.
func (d *DB) NotificationChannelByID(ctx context.Context, id int64) (*NotificationChannel, error) {
	row := d.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=$1`, id)
	c, err := scanNotificationChannel(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotificationChannelNotFound
	}
	return c, err
}

// SaveNotificationChannel creates or updates a channel.
//
// On update only overwrites fields explicitly provided by caller (not nil / not empty),
// so frontend can submit partial drawer form without having to echo back config fields
// it didn't display — echoing back would cause "mask value overwrites real key" accidents.
func (d *DB) SaveNotificationChannel(ctx context.Context, c *NotificationChannel) (int64, error) {
	if c.Mode == "" {
		c.Mode = NotifyModeRealtime
	}
	// Here deliberately **don't** process 0: 0 is valid config, meaning "unlimited rate".
	//
	// Used to write `if c.RatePerMin <= 0 { c.RatePerMin = default }`, intent was "give safe
	// default when not specified", but that also swallowed "explicitly set to 0" — docs, UI
	// hints and takeTokens all interpret 0 as unlimited, only here silently changed to 20
	// (dingtalk/wecom/telegram) or 100 (feishu), operator thought rate limit enabled but
	// actually capped at 20/min with no hint.
	//
	// "Not specified" vs "explicit 0" distinction only caller knows (field absent in request
	// vs explicitly passed 0), so default value filled by server layer on field absent, see
	// notifyCreateChannel.
	if c.RatePerMin < 0 {
		return 0, errors.New("rate limit value cannot be negative")
	}
	if c.Config == nil {
		c.Config = json.RawMessage(`{}`)
	}
	if c.Filter == nil {
		c.Filter = json.RawMessage(`{}`)
	}
	enabled := c.IsEnabled()

	if c.ID == 0 {
		var id int64
		err := d.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin).Scan(&id)
		return id, err
	}
	res, err := d.ExecContext(ctx, `UPDATE notification_channels
SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8
WHERE id=$1`,
		c.ID, c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

// SetNotificationChannelEnabled toggles enabled.
//
// When disabling a channel, mark its unsent deliveries as skipped: otherwise re-enabling
// later would suddenly deliver a batch of "backlog from disabled period" old vulns, stale
// timing and easily mistaken for new.
func (d *DB) SetNotificationChannelEnabled(ctx context.Context, id int64, enabled bool) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, id, enabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotificationChannelNotFound
		}
		if !enabled {
			if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, last_error=$3
WHERE channel_id=$1 AND state IN ($4,$5)`,
				id, NotifyStateSkipped, "channel already disabled", NotifyStatePending, NotifyStateSending); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteNotificationChannel deletes channel. Its delivery history cascades delete via FK
// (channel config gone, history uninterpretable).
func (d *DB) DeleteNotificationChannel(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

// RecordNotificationEventTx inserts a push event **best-effort** inside caller's transaction.
//
// This is the only notify-related change on the vulnerability write path: one INSERT,
// reads no tables, runs no filter. Transaction commit guarantees "vuln persisted" AND
// "push task exists" atomic consistency, no window where commit succeeds but queue
// missed, message lost forever.
//
// Two key designs, both deliberate:
//
//  1. **Why SAVEPOINT**: In PostgreSQL, any statement error inside transaction puts the
//     whole transaction in aborted status, all subsequent statements (including COMMIT)
//     fail. So "ignore this INSERT's error, let caller continue commit" is impossible in PG
//     — unless using savepoint to isolate error to this one statement. Without savepoint,
//     only "full rollback" remains an option.
//
//  2. **Why full rollback is wrong**: Push is convenience feature, vuln record is the
//     product itself. A notify table issue (old DB not migrated, momentary disk fault)
//     shouldn't prevent high-severity vuln from persisting. So isolate error, log,
//     return false, let vuln write commit as usual — cost is losing this one push.
//     Return bool not error is deliberate: caller shouldn't treat it as write-affecting error.
func RecordNotificationEventTx(ctx context.Context, tx *sql.Tx, kind string, findingID int64, snap notify.Snapshot) bool {
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[notify] serialize push event failed finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT notify_event`); err != nil {
		log.Printf("[notify] create savepoint failed finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)`,
		kind, findingID, string(raw)); err != nil {
		log.Printf("[notify] write push event failed finding=%d(vuln record unaffected): %v", findingID, err)
		// Rollback to savepoint, rescue transaction from aborted status.
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT notify_event`); rbErr != nil {
			log.Printf("[notify] rollback to savepoint failed finding=%d: %v", findingID, rbErr)
		}
		return false
	}
	// Release savepoint, avoid accumulating useless savepoints in long transaction.
	_, _ = tx.ExecContext(ctx, `RELEASE SAVEPOINT notify_event`)
	return true
}

// AddNotificationEvent is InsertNotificationEventTx's standalone transaction version, for
// call sites not inside an existing transaction (e.g., channel's "send test message",
// which has no real finding).
func (d *DB) AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, fmt.Errorf("serialize notification event snapshot failed: %w", err)
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id`,
		kind, findingID, string(raw)).Scan(&id)
	return id, err
}

// FanOutPendingEvents fans out undispatched vuln events by current enabled channels into
// delivery tasks, returns this round's processed event count and new delivery count.
//
// Entire round in one transaction: events claimed with FOR UPDATE SKIP LOCKED, multiple
// processes running simultaneously each claim different rows (same technique as archive
// queue claiming in project, see db/task_archives.go's completeNextArchiveJob).
//
// Filter matching deliberately in Go not SQL: channel filter conditions are a set of
// optional JSONB fields, expressing six combinations in SQL would make query hard to
// maintain, while channel count is "manually configured few", full load then in-memory
// per-item match is faster and easier to test.
//
// Events not hitting any channel also marked fanned_out — otherwise they'd stay in
// pending set forever, re-scanned every tick.
func (d *DB) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	if limit <= 0 {
		limit = 200
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after successful commit

	channels, err := listEnabledNotificationChannelsTx(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, finding_id, snapshot FROM notification_events
WHERE NOT fanned_out ORDER BY id FOR UPDATE SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return 0, 0, err
	}
	var (
		events      []NotificationEvent
		parsedSnaps []notify.Snapshot
	)
	for rows.Next() {
		var ev NotificationEvent
		if err := rows.Scan(&ev.ID, &ev.Kind, &ev.FindingID, &ev.Snapshot); err != nil {
			rows.Close()
			return 0, 0, err
		}
		var snap notify.Snapshot
		// Snapshot is our own write, theoretically always parseable; parse failure doesn't
		// block delivery stream, but this event will be skipped by all channels with filter
		// conditions due to all-empty fields — better miss one push than let a bad row
		// stall the whole queue.
		_ = json.Unmarshal(ev.Snapshot, &snap)
		// kind uses row value: snapshot copy is for rendering, may have been written by
		// old version.
		snap.Kind = ev.Kind
		events = append(events, ev)
		parsedSnaps = append(parsedSnaps, snap)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if len(events) == 0 {
		return 0, 0, tx.Commit()
	}

	type pending struct {
		eventID   int64
		channelID int64
	}
	var toInsert []pending
	for i, snap := range parsedSnaps {
		for _, ch := range channels {
			if !notify.Match(notify.ParseFilter(ch.Filter), snap) {
				continue
			}
			toInsert = append(toInsert, pending{eventID: events[i].ID, channelID: ch.ID})
		}
	}
	if len(toInsert) > 0 {
		var (
			vals []string
			args []any
		)
		for _, p := range toInsert {
			vals = append(vals, fmt.Sprintf("($%d,$%d)", len(args)+1, len(args)+2))
			args = append(args, p.eventID, p.channelID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(event_id,channel_id) VALUES `+strings.Join(vals, ","), args...); err != nil {
			return 0, 0, err
		}
	}

	// Mark this round's events as fanned_out. Events hitting no channel also marked (see
	// function comment).
	ids := make([]string, 0, len(events))
	markArgs := make([]any, 0, len(events))
	for _, ev := range events {
		markArgs = append(markArgs, ev.ID)
		ids = append(ids, fmt.Sprintf("$%d", len(markArgs)))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_events SET fanned_out=true WHERE id IN (`+strings.Join(ids, ",")+`)`, markArgs...); err != nil {
		return 0, 0, err
	}
	return len(events), len(toInsert), tx.Commit()
}

// listEnabledNotificationChannelsTx gets enabled channels inside a transaction. Count is
// small, no pagination or cache — cache would introduce "when does config change take
// effect" extra timing issue.
func listEnabledNotificationChannelsTx(ctx context.Context, tx *sql.Tx) ([]*NotificationChannel, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, kind, config, mode, filter, rate_per_min
FROM notification_channels WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		var c NotificationChannel
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// NotificationAssetNames parses asset ids into short display names for push messages.
//
// Return order and input consistent, length may be less than input (non-existent ids
// skipped). Preserve input order so same vuln's message has stable asset order across
// multiple deliveries — otherwise retry would change asset order in message, misread as
// "assets changed".
func (d *DB) NotificationAssetNames(ctx context.Context, ids []int64) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph, args := placeholders(1, ids)
	rows, err := d.QueryContext(ctx, `SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := map[int64]string{}
	for rows.Next() {
		var (
			id                int64
			typ               string
			domain, ip, url   sql.NullString
			appName, bundleID sql.NullString
		)
		if err := rows.Scan(&id, &typ, &domain, &ip, &url, &appName, &bundleID); err != nil {
			return nil, err
		}
		labels[id] = assetDisplayName(typ, domain.String, ip.String, url.String, appName.String, bundleID.String)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if label, ok := labels[id]; ok && label != "" {
			out = append(out, label)
		}
	}
	return out, nil
}

// assetDisplayName picks most distinctive identifier by asset type.
// Fallback returns empty string, caller decides how to present "asset name unavailable" —
// this function doesn't fabricate placeholder, otherwise "Asset #42" noise would mix into
// push messages, readers might think it's a real domain.
func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	pick := func(vals ...string) string {
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return pick(appName, bundleID)
	case "service", "endpoint":
		return pick(url, domain, ip)
	default:
		return pick(domain, ip, url, appName)
	}
}

// SetFindingStatusWithNotify updates vuln triage status, and logs a status change
// push event in the same transaction.
//
// Returns from=previous status; found=vuln exists; notified=event logged successfully.
//
// Three deliberate behaviors:
//   - No event logged when status doesn't actually change. Frontend drawer duplicate
//     submitting same value, or automation script idempotent replay, shouldn't produce
//     push noise.
//   - Returns found=false and does no writes when vuln doesn't exist, caller translates
//     to 404.
//   - Event logging failure doesn't affect status update (see RecordNotificationEventTx
//     savepoint explanation), so notified=false means status already changed
//     successfully, caller shouldn't error.
func (d *DB) SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found bool, notified bool, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		from, found, _, notified, txErr = SetFindingStatusTx(ctx, tx, id, status)
		return txErr
	})
	return from, found, notified, err
}

// SetFindingStatusTx updates vuln status and logs status change push event inside
// **caller's transaction**.
//
// Extracted as transaction-level function so all status-changing paths share same
// semantics — previously only patchFinding used notify version, while **retest
// conclusion "already fixed"** (finding_retests' `UPDATE findings SET status=...`) was
// direct DB write, so channels with `on_status_change` got zero push for such status
// transitions: UI status silently changed, ops only discovered on open platform.
//
// Returns from=previous status, found=vuln exists, changed=status actually changed,
// notified=event logged successfully (logging failure doesn't affect status update, see
// RecordNotificationEventTx).
func SetFindingStatusTx(ctx context.Context, tx *sql.Tx, id int64, status string) (from string, found bool, changed bool, notified bool, err error) {
	var (
		vulnclass, name, severity, summary string
		taskID                             sql.NullInt64
		assetIDs                           []byte
	)
	scanErr := tx.QueryRowContext(ctx, `SELECT vulnclass, name, severity, summary, task_id, asset_ids, status
FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&vulnclass, &name, &severity, &summary, &taskID, &assetIDs, &from)
	if scanErr == sql.ErrNoRows {
		return "", false, false, false, nil
	}
	if scanErr != nil {
		return "", false, false, false, scanErr
	}
	found = true
	if from == status {
		return from, true, false, false, nil
	}
	res, err := tx.ExecContext(ctx, `UPDATE findings SET status=$1, updated_at=now() WHERE id=$2`, status, id)
	if err != nil {
		return from, true, false, false, err
	}
	rows, rerr := res.RowsAffected()
	if rerr != nil {
		return from, true, false, false, rerr
	}
	if rows == 0 {
		return from, true, false, false, nil
	}
	changed = true

	var assetIDList []int64
	if len(assetIDs) > 0 {
		_ = json.Unmarshal(assetIDs, &assetIDList)
	}
	var taskIDVal int64
	if taskID.Valid {
		taskIDVal = taskID.Int64
	}
	notified = RecordNotificationEventTx(ctx, tx, notify.EventFindingStatusChanged, id, notify.Snapshot{
		Kind:       notify.EventFindingStatusChanged,
		FindingID:  id,
		TaskID:     taskIDVal,
		VulnClass:  vulnclass,
		Name:       name,
		Severity:   severity,
		Summary:    summary,
		AssetIDs:   assetIDList,
		FromStatus: from,
		ToStatus:   status,
	})
	return from, true, changed, notified, nil
}