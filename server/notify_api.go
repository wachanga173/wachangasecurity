package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/wachanga173/wachangasecurity/db"
	"github.com/wachanga173/wachangasecurity/notify"
)

// This file is the HTTP interface for push functionality. All routes are mounted after requireAuth (see Handler()),
// consistent with other management interfaces.

// notifyChannelDTO is the external representation of a channel.
//
// Config is the **masked** config: credential fields are replaced with values starting with
// notify.MaskedPrefix. If the frontend submits the masked value back unchanged, it means
// "this field wasn't modified", and the server keeps the original stored value
// (see notify.MergeConfig).
type notifyChannelDTO struct {
	ID         int64          `json:"id"`
	Name       string         `json:"name"`
	Kind       string         `json:"kind"`
	Enabled    bool           `json:"enabled"`
	Mode       string         `json:"mode"`
	Config     map[string]any `json:"config"`
	Filter     notify.Filter  `json:"filter"`
	RatePerMin int            `json:"rate_per_min"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
	// SecretKeys tells the frontend which fields are credentials, so it can render password
	// boxes and the "leave empty to keep unchanged" hint. Declared by the channel itself
	// (notify.Channel.SecretKeys); the frontend doesn't hardcode channel knowledge.
	SecretKeys []string `json:"secret_keys"`
}

// notifyDeliveryDTO is the external representation of delivery history.
type notifyDeliveryDTO struct {
	ID          int64      `json:"id"`
	FindingID   int64      `json:"finding_id,string"`
	EventKind   string     `json:"event_kind"`
	ChannelID   int64      `json:"channel_id"`
	ChannelName string     `json:"channel_name"`
	ChannelKind string     `json:"channel_kind"`
	State       string     `json:"state"`
	Attempts    int        `json:"attempts"`
	LastError   string     `json:"last_error"`
	BatchID     *int64     `json:"batch_id,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	SentAt      *time.Time `json:"sent_at,omitempty"`
	NextAttempt time.Time  `json:"next_attempt_at"`
	// Message title summary, so the history list shows what was pushed without expanding it.
	Title    string `json:"title"`
	Severity string `json:"severity"`
}

func toNotifyChannelDTO(ch *db.NotificationChannel) notifyChannelDTO {
	var cfg map[string]any
	if len(ch.Config) > 0 {
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	secrets := []string{}
	if c, ok := notify.Get(ch.Kind); ok {
		secrets = c.SecretKeys()
	}
	return notifyChannelDTO{
		ID:         ch.ID,
		Name:       ch.Name,
		Kind:       ch.Kind,
		Enabled:    ch.IsEnabled(),
		Mode:       ch.Mode,
		Config:     notify.MaskConfig(ch.Kind, cfg),
		Filter:     notify.ParseFilter(ch.Filter),
		RatePerMin: ch.RatePerMin,
		CreatedAt:  ch.CreatedAt,
		UpdatedAt:  ch.UpdatedAt,
		SecretKeys: secrets,
	}
}

func toNotifyDeliveryDTO(dl *db.NotificationDelivery) notifyDeliveryDTO {
	snap, _ := parseSnapshot(dl)
	dto := notifyDeliveryDTO{
		ID:          dl.ID,
		FindingID:   dl.FindingID,
		EventKind:   dl.EventKind,
		ChannelID:   dl.ChannelID,
		ChannelName: dl.ChannelName,
		ChannelKind: dl.ChannelKind,
		State:       dl.State,
		Attempts:    dl.Attempts,
		LastError:   dl.LastError,
		BatchID:     dl.BatchID,
		CreatedAt:   dl.CreatedAt,
		SentAt:      dl.SentAt,
		NextAttempt: dl.NextAttemptAt,
		Severity:    snap.Severity,
	}
	if snap.Name != "" {
		dto.Title = snap.Name
	} else {
		dto.Title = snap.VulnClass
	}
	return dto
}

// notifyMeta returns the static metadata and global settings the notification page needs, all
// in one request, so the frontend doesn't fire three requests just to render a dropdown.
// Now uses channel types from DB (notification_channel_types table) instead of hardcoded registry.
func (s *Server) notifyMeta(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// Load channel types from DB (only enabled ones)
	types, err := pg.ListNotificationChannelTypes(r.Context())
	if err != nil {
		log.Printf("[notify] failed to load channel types for meta: %v", err)
		// Fallback to built-in registry
		kinds := make([]map[string]any, 0, len(notify.Kinds()))
		for _, k := range notify.Kinds() {
			ch, _ := notify.Get(k)
			kinds = append(kinds, map[string]any{
				"kind":                 k,
				"default_rate_per_min": ch.DefaultRatePerMin(),
				"secret_keys":          ch.SecretKeys(),
			})
		}
		writeMetaResponse(w, pg, kinds, r)
		return
	}
	kinds := make([]map[string]any, 0, len(types))
	for _, ct := range types {
		if !ct.Enabled {
			continue
		}
		var secretKeys []string
		if len(ct.SecretKeys) > 0 {
			_ = json.Unmarshal(ct.SecretKeys, &secretKeys)
		}
		kinds = append(kinds, map[string]any{
			"kind":                 ct.Kind,
			"label":                ct.Label,
			"description":          ct.Description,
			"region":               ct.Region,
			"builtin":              ct.Builtin,
			"default_rate_per_min": ct.DefaultRatePerMin,
			"secret_keys":          secretKeys,
		})
	}
	writeMetaResponse(w, pg, kinds, r)
}

func writeMetaResponse(w http.ResponseWriter, pg *db.DB, kinds []map[string]any, r *http.Request) {
	baseURL, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	digest, _, _ := pg.GetSetting(settingNotifyDigestMinutes)
	stats, err := pg.NotificationStatsSnapshot(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"kinds":               kinds,
		"enabled":             pg.GetBool(settingNotifyEnabled, true),
		"public_base_url":     baseURL,
		"digest_interval_min": digest,
		"defaults": map[string]any{
			"digest_interval_min": notifyDefaultDigestMinutes,
		},
		"stats": stats,
	})
}

func (s *Server) notifyListChannels(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	channels, err := pg.ListNotificationChannels(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]notifyChannelDTO, 0, len(channels))
	for _, ch := range channels {
		out = append(out, toNotifyChannelDTO(ch))
	}
	writeJSON(w, 200, map[string]any{"channels": out})
}

// notifyChannelRequest is the request body for creating/updating a channel.
//
// All business fields are pointers, to distinguish "not sent" from "sent as a zero value":
// under PATCH semantics, fields that weren't sent must keep their stored values.
type notifyChannelRequest struct {
	Name       *string        `json:"name"`
	Kind       *string        `json:"kind"`
	Enabled    *bool          `json:"enabled"`
	Mode       *string        `json:"mode"`
	Config     map[string]any `json:"config"`
	Filter     *notify.Filter `json:"filter"`
	RatePerMin *int           `json:"rate_per_min"`
}

func (s *Server) notifyCreateChannel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req notifyChannelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "request body is not valid JSON: "+err.Error())
		return
	}
	if req.Kind == nil || !notify.ValidKind(*req.Kind) {
		writeErr(w, 400, fmt.Sprintf("invalid channel kind, options: %s", strings.Join(notify.Kinds(), " / ")))
		return
	}
	name := ""
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if name == "" {
		writeErr(w, 400, "missing channel name")
		return
	}
	channel, _ := notify.Get(*req.Kind)
	if err := channel.Validate(req.Config); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ch := &db.NotificationChannel{
		Name:       name,
		Kind:       *req.Kind,
		Enabled:    req.Enabled,
		Mode:       db.NotifyModeRealtime,
		RatePerMin: channel.DefaultRatePerMin(),
	}
	if req.Mode != nil {
		if !db.ValidNotifyMode(*req.Mode) {
			writeErr(w, 400, "invalid push mode, options: realtime / digest")
			return
		}
		ch.Mode = *req.Mode
	}
	if req.RatePerMin != nil {
		// If a value is explicitly given, use it as-is — including 0, which means "unlimited"
		// and is a valid configuration.
		if *req.RatePerMin < 0 {
			writeErr(w, 400, "rate limit cannot be negative")
			return
		}
		ch.RatePerMin = *req.RatePerMin
	}
	// Only apply the channel default when the field is absent. The default must be decided here
	// rather than in the db layer: only the request body can distinguish "field not sent" from
	// "explicitly sent 0", and the two mean completely different things (the former = use
	// default, the latter = unlimited). If the db layer also treats 0 as unspecified, the
	// unlimited configuration becomes unreachable.
	if req.RatePerMin == nil {
		ch.RatePerMin = channel.DefaultRatePerMin()
	}
	if req.Filter != nil {
		// Validate value-constrained filter fields (e.g. min_severity) on write. See
		// notify.Filter.Validate: a typo'd threshold would silently disable the filter and push
		// everything, so it must be blocked at the entry point.
		if err := req.Filter.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		raw, _ := json.Marshal(req.Filter)
		ch.Filter = raw
	}
	rawCfg, _ := json.Marshal(req.Config)
	ch.Config = rawCfg

	id, err := pg.SaveNotificationChannel(r.Context(), ch)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) notifyUpdateChannel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid channel id")
		return
	}
	current, err := pg.NotificationChannelByID(r.Context(), id)
	if err != nil {
		notifyChannelLookupErr(w, err)
		return
	}
	var req notifyChannelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "request body is not valid JSON: "+err.Error())
		return
	}

	// kind may be changed, but changing the kind means the whole set of credential fields is
	// replaced and cannot be merged with the old config.
	kind := current.Kind
	if req.Kind != nil {
		if !notify.ValidKind(*req.Kind) {
			writeErr(w, 400, fmt.Sprintf("invalid channel kind, options: %s", strings.Join(notify.Kinds(), " / ")))
			return
		}
		kind = *req.Kind
	}
	channel, _ := notify.Get(kind)

	var stored map[string]any
	if kind == current.Kind {
		if len(current.Config) > 0 {
			_ = json.Unmarshal(current.Config, &stored)
		}
	}
	if stored == nil {
		stored = map[string]any{}
	}
	// Use PrepareConfigUpdate rather than a bare MergeConfig: when the target address changes,
	// the operator must re-confirm the credential fields, otherwise "only change the address,
	// keep the credentials" would send the real stored credentials to the new address.
	merged, err := notify.PrepareConfigUpdate(kind, stored, req.Config)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := channel.Validate(merged); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rawCfg, _ := json.Marshal(merged)

	ch := &db.NotificationChannel{
		ID:         id,
		Name:       current.Name,
		Kind:       kind,
		Enabled:    current.Enabled,
		Mode:       current.Mode,
		Config:     rawCfg,
		Filter:     current.Filter,
		RatePerMin: current.RatePerMin,
	}
	if req.Name != nil {
		if ch.Name = strings.TrimSpace(*req.Name); ch.Name == "" {
			writeErr(w, 400, "channel name cannot be empty")
			return
		}
	}
	if req.Enabled != nil {
		ch.Enabled = req.Enabled
	}
	if req.Mode != nil {
		if !db.ValidNotifyMode(*req.Mode) {
			writeErr(w, 400, "invalid push mode, options: realtime / digest")
			return
		}
		ch.Mode = *req.Mode
	}
	if req.RatePerMin != nil {
		if *req.RatePerMin < 0 {
			writeErr(w, 400, "rate limit cannot be negative")
			return
		}
		ch.RatePerMin = *req.RatePerMin
	}
	if req.Filter != nil {
		if err := req.Filter.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		raw, _ := json.Marshal(req.Filter)
		ch.Filter = raw
	}

	// Go through SetNotificationChannelEnabled rather than SaveNotificationChannel, so that
	// "disabling" also marks existing pending deliveries as skipped, avoiding a batch of stale
	// backlogged messages when re-enabled.
	enabledChanged := ch.Enabled != nil && current.Enabled != nil && *ch.Enabled != *current.Enabled
	if enabledChanged {
		// First persist the config update (with enabled still at its old value, to avoid
		// triggering the skip logic early), then flip the switch separately. There is no
		// concurrency window between the two steps: this endpoint is the only place that
		// modifies these two fields.
		prev := ch.Enabled
		ch.Enabled = current.Enabled
		if _, err := pg.SaveNotificationChannel(r.Context(), ch); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := pg.SetNotificationChannelEnabled(r.Context(), id, *prev); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"id": id})
		return
	}
	if _, err := pg.SaveNotificationChannel(r.Context(), ch); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) notifyDeleteChannel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid channel id")
		return
	}
	if err := pg.DeleteNotificationChannel(r.Context(), id); err != nil {
		notifyChannelLookupErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// notifyTestChannel sends a test message with the currently saved config.
//
// It calls the channel's Send directly instead of going through the delivery queue: the point
// of the test is to tell the user immediately "can this config send", while the queue would
// hide the result in the delivery history and the user would have to dig through it to find
// out. So this endpoint is **synchronous**, with a timeout cap set by the notify package's
// HTTP client (15 seconds).
func (s *Server) notifyTestChannel(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid channel id")
		return
	}
	ch, err := pg.NotificationChannelByID(r.Context(), id)
	if err != nil {
		notifyChannelLookupErr(w, err)
		return
	}
	channel, ok := notify.Get(ch.Kind)
	if !ok {
		writeErr(w, 400, fmt.Sprintf("channel kind %q is not registered", ch.Kind))
		return
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	if err := channel.Validate(cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	msg := notifyTestMessage(s.notifierBaseURL(pg))
	start := time.Now()
	// The test message is a single one, so the delivered count isn't needed here (for a single
	// message the channel length limit is covered by truncation, no segmentation involved).
	if _, err := channel.Send(r.Context(), cfg, msg); err != nil {
		// Pass the channel's raw error back to the user as-is — it's their only clue when
		// debugging the config.
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"latency_ms": time.Since(start).Milliseconds(),
	})
}

// notifyTestMessage builds the test message. Deliberately uses content that is obviously a
// test: recipients should not mistake it for a real finding.
func notifyTestMessage(baseURL string) notify.Message {
	return notify.Message{
		Items: []notify.Item{{
			FindingID: 0,
			Name:      "Test message · channel config OK",
			VulnClass: "connectivity test",
			Severity:  "low",
			Summary:   "This is a test message from the WACHANGA push channel; receiving it means this channel's config works.",
			Assets:    []string{"wachanga.example.com"},
			DetailURL: baseURL,
		}},
		HomeURL: baseURL,
	}
}

// notifierBaseURL reads the external address used for links.
func (s *Server) notifierBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return trimTrailingSlash(v)
}

func (s *Server) notifyListDeliveries(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	f := db.NotificationDeliveryFilter{
		State:     r.URL.Query().Get("state"),
		EventKind: r.URL.Query().Get("event_kind"),
	}
	if v := r.URL.Query().Get("channel_id"); v != "" {
		f.ChannelID = int64(atoiDefault(v, 0))
	}
	page := queryInt(r, "page", 1)
	pageSize := queryInt(r, "page_size", 50)
	items, total, err := pg.ListNotificationDeliveries(r.Context(), f, page, pageSize)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]notifyDeliveryDTO, 0, len(items))
	for _, dl := range items {
		out = append(out, toNotifyDeliveryDTO(dl))
	}
	writeJSON(w, 200, map[string]any{"deliveries": out, "total": total, "page": page, "page_size": pageSize})
}

func (s *Server) notifyRetryDelivery(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid delivery id")
		return
	}
	if err := pg.RetryNotificationDelivery(r.Context(), id); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// notifyChannelLookupErr translates "channel not found" into a 404, all other errors into a 500.
func notifyChannelLookupErr(w http.ResponseWriter, err error) {
	if errors.Is(err, db.ErrNotificationChannelNotFound) {
		writeErr(w, 404, "notification channel not found")
		return
	}
	writeErr(w, 500, err.Error())
}

// initNotificationChannelTypes initializes the notification channel registry at startup.
// 1. Registers built-in channels
// 2. Loads channel type definitions from DB
// 3. Registers custom webhook variants (builtin=false) using the generic webhook implementation
// 4. Seeds built-in channel types if they don't exist in DB yet
func (s *Server) initNotificationChannelTypes() {
	ctx := context.Background()
	pg := s.m.pg
	if pg == nil {
		log.Printf("[notify] DB not available, skipping channel type init")
		return
	}

	// 1. Register built-in channel implementations
	notify.InitRegistry()

	// 2. Load channel types from DB
	types, err := pg.ListNotificationChannelTypes(ctx)
	if err != nil {
		log.Printf("[notify] failed to load channel types: %v", err)
		// Fallback: seed built-ins if DB error
		s.seedBuiltinChannelTypes(ctx)
		return
	}

	// 3. Register each enabled type
	for _, ct := range types {
		if !ct.Enabled {
			continue
		}
		if ct.Builtin {
			// Builtin: implementation already registered via InitRegistry()
			// Just ensure it exists in registry
			if _, ok := notify.Get(ct.Kind); !ok {
				log.Printf("[notify] builtin channel %q not found in registry", ct.Kind)
			}
		} else {
			// Custom webhook variant: register with generic webhook implementation
			notify.RegisterCustomWebhook(ct.Kind)
		}
	}

	// 4. Seed built-in types if missing (first run)
	if len(types) == 0 {
		s.seedBuiltinChannelTypes(ctx)
	}
}

// seedBuiltinChannelTypes creates DB entries for all built-in channel types.
func (s *Server) seedBuiltinChannelTypes(ctx context.Context) {
	pg := s.m.pg
	builtinTypes := []*db.NotificationChannelType{
		{
			Kind:              "dingtalk",
			Label:             "DingTalk",
			Description:       "DingTalk custom robot (enterprise chat)",
			Region:            "Global",
			Enabled:           true,
			Builtin:           true,
			DefaultRatePerMin: 20,
			SecretKeys:        json.RawMessage(`["webhook","secret"]`),
			FieldDefs: json.RawMessage(`[
				{"key":"webhook","label":"Webhook URL","kind":"text","placeholder":"https://oapi.dingtalk.com/robot/send?access_token=..."},
				{"key":"secret","label":"Signing secret","kind":"password","help":"Fill in when the bot uses \"Sign\"; leave empty for \"custom keyword\" or no security setting"}
			]`),
		},
		{
			Kind:              "feishu",
			Label:             "Feishu / Lark",
			Description:       "Feishu / Lark custom bot (enterprise chat)",
			Region:            "Global",
			Enabled:           true,
			Builtin:           true,
			DefaultRatePerMin: 20,
			SecretKeys:        json.RawMessage(`["webhook","secret"]`),
			FieldDefs: json.RawMessage(`[
				{"key":"webhook","label":"Webhook URL","kind":"text","placeholder":"https://open.feishu.cn/open-apis/bot/v2/hook/..."},
				{"key":"secret","label":"Signature verification key","kind":"password","help":"Fill in when the bot has \"signature verification\" enabled"}
			]`),
		},
		{
			Kind:              "wecom",
			Label:             "WeCom / WeChat Work",
			Description:       "WeCom / WeChat Work webhook (enterprise chat)",
			Region:            "Global",
			Enabled:           true,
			Builtin:           true,
			DefaultRatePerMin: 20,
			SecretKeys:        json.RawMessage(`["webhook"]`),
			FieldDefs: json.RawMessage(`[
				{"key":"webhook","label":"Webhook URL","kind":"text","placeholder":"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..."}
			]`),
		},
		{
			Kind:              "webhook",
			Label:             "Generic Webhook",
			Description:       "Generic HTTP webhook — works with Slack, Discord, Teams, Mattermost, custom endpoints",
			Region:            "Universal",
			Enabled:           true,
			Builtin:           true,
			DefaultRatePerMin: 60,
			SecretKeys:        json.RawMessage(`["url"]`),
			FieldDefs: json.RawMessage(`[
				{"key":"url","label":"Target URL","kind":"text","placeholder":"https://your-endpoint.example.com/hook"},
				{"key":"method","label":"Request method","kind":"select","options":[{"value":"POST","label":"POST (with body)"},{"value":"PUT","label":"PUT (with body)"},{"value":"PATCH","label":"PATCH (with body)"},{"value":"GET","label":"GET (no body)"}]},
				{"key":"headers","label":"Custom headers","kind":"kv","help":"One KEY=VALUE per line, e.g. Authorization=Bearer xxx"},
				{"key":"body_template","label":"Body template","kind":"textarea","help":"Leave empty for default. Variables: {{.Title}} {{.Batch}} {{.Count}} {{.HomeURL}} {{.SentAt}}, plus .Name/.VulnClass/.Severity/.Summary/.Assets/.DetailURL/.StatusLabel under range .Items. Use {{json .Xxx}} for strings."}
			]`),
		},
		{
			Kind:              "telegram",
			Label:             "Telegram",
			Description:       "Telegram Bot API",
			Region:            "Global",
			Enabled:           true,
			Builtin:           true,
			DefaultRatePerMin: 30,
			SecretKeys:        json.RawMessage(`["bot_token"]`),
			FieldDefs: json.RawMessage(`[
				{"key":"bot_token","label":"Bot Token","kind":"password","placeholder":"123456:ABC-DEF..."},
				{"key":"chat_id","label":"Chat ID","kind":"text","placeholder":"-1001234567890"},
				{"key":"base_url","label":"API URL","kind":"text","placeholder":"https://api.telegram.org","help":"Leave empty for official endpoint; fill for self-hosted Bot API proxy"}
			]`),
		},
		{
			Kind:              "email",
			Label:             "Email (SMTP)",
			Description:       "Email via SMTP (any provider)",
			Region:            "Universal",
			Enabled:           true,
			Builtin:           true,
			DefaultRatePerMin: 10,
			SecretKeys:        json.RawMessage(`["password"]`),
			FieldDefs: json.RawMessage(`[
				{"key":"host","label":"SMTP server","kind":"text","placeholder":"smtp.example.com"},
				{"key":"port","label":"Port","kind":"number","placeholder":"587","help":"587 uses STARTTLS; for 465 turn on Implicit TLS"},
				{"key":"username","label":"Username","kind":"text"},
				{"key":"password","label":"Password / auth code","kind":"password"},
				{"key":"from","label":"From","kind":"text","placeholder":"wachanga@example.com"},
				{"key":"to","label":"Recipients","kind":"list","help":"Separate multiple addresses with commas"},
				{"key":"tls","label":"Implicit TLS","kind":"switch","help":"Turn on for port 465; keep off for 587 (STARTTLS is automatic)"}
			]`),
		},
	}

	for _, ct := range builtinTypes {
		_, err := pg.UpsertNotificationChannelType(ctx, ct)
		if err != nil {
			log.Printf("[notify] seed builtin %s: %v", ct.Kind, err)
		} else {
			log.Printf("[notify] seeded builtin channel type: %s", ct.Kind)
		}
	}
}

// notifyListChannelTypes returns all channel type definitions for the UI.
func (s *Server) notifyListChannelTypes(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	types, err := pg.ListNotificationChannelTypes(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(types))
	for _, ct := range types {
		var secretKeys []string
		if len(ct.SecretKeys) > 0 {
			_ = json.Unmarshal(ct.SecretKeys, &secretKeys)
		}
		var fieldDefs []map[string]any
		if len(ct.FieldDefs) > 0 {
			_ = json.Unmarshal(ct.FieldDefs, &fieldDefs)
		}
		out = append(out, map[string]any{
			"id":                   ct.ID,
			"kind":                 ct.Kind,
			"label":                ct.Label,
			"description":          ct.Description,
			"region":               ct.Region,
			"enabled":              ct.Enabled,
			"builtin":              ct.Builtin,
			"default_rate_per_min": ct.DefaultRatePerMin,
			"secret_keys":          secretKeys,
			"field_defs":           fieldDefs,
			"created_at":           ct.CreatedAt,
			"updated_at":           ct.UpdatedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"channel_types": out})
}

// notifyUpdateChannelType updates a channel type definition (admin only).
func (s *Server) notifyUpdateChannelType(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Kind              string          `json:"kind"`
		Label             string          `json:"label"`
		Description       string          `json:"description"`
		Region            string          `json:"region"`
		Enabled           bool            `json:"enabled"`
		DefaultRatePerMin int             `json:"default_rate_per_min"`
		SecretKeys        json.RawMessage `json:"secret_keys"`
		FieldDefs         json.RawMessage `json:"field_defs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if req.Kind == "" {
		writeErr(w, 400, "kind is required")
		return
	}
	// Builtin kinds cannot change builtin flag or kind
	existing, err := pg.GetNotificationChannelType(r.Context(), req.Kind)
	if err == nil && existing.Builtin && !req.Enabled && existing.Enabled {
		// Allow disabling builtins, but warn
		log.Printf("[notify] builtin channel type %s disabled", req.Kind)
	}
	ct := &db.NotificationChannelType{
		Kind:              req.Kind,
		Label:             req.Label,
		Description:       req.Description,
		Region:            req.Region,
		Enabled:           req.Enabled,
		Builtin:           false, // custom types are never builtin
		DefaultRatePerMin: req.DefaultRatePerMin,
		SecretKeys:        req.SecretKeys,
		FieldDefs:         req.FieldDefs,
	}
	_, err = pg.UpsertNotificationChannelType(r.Context(), ct)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// If it's a custom webhook variant (not builtin), register it
	if !ct.Builtin && ct.Enabled {
		notify.RegisterCustomWebhook(ct.Kind)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "kind": ct.Kind})
}

// notifyDeleteChannelType deletes a custom channel type (admin only).
func (s *Server) notifyDeleteChannelType(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	kind := strings.TrimPrefix(r.URL.Path, "/api/notify/channel-types/")
	if kind == "" {
		writeErr(w, 400, "kind required")
		return
	}
	// Prevent deleting builtins
	existing, err := pg.GetNotificationChannelType(r.Context(), kind)
	if err == nil && existing.Builtin {
		writeErr(w, 400, "cannot delete builtin channel type")
		return
	}
	if err := pg.DeleteNotificationChannelType(r.Context(), kind); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
