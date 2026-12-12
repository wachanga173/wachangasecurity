package notify

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Channel is a notification channel adapter. Implementations MUST be **stateless**:
// a single instance is concurrently reused by multiple channel configurations,
// credentials are always passed via the cfg parameter.
type Channel interface {
	// Kind returns the channel type identifier, must match registry key.
	Kind() string
	// Validate is called when saving config, validates required fields and format.
	// Returned error is shown directly to the configurator, so message should say
	// "missing which field" rather than generic "invalid config".
	Validate(cfg map[string]any) error
	// Send delivers one message, returns **actual number of entries delivered** and error.
	//
	// Why return count: every platform has message length limits; when summary message
	// can't fit the whole batch it gets truncated. If caller unconditionally marks
	// whole batch as delivered, truncated entries disappear — invisible in message,
	// delivery history shows success, nowhere to discover vulns never sent. With kept
	// returned, caller only marks first kept entries, rest wait for next batch.
	//
	// Returned error means delivery failure; *PermanentError means shouldn't retry.
	// On failure kept is meaningless, caller should ignore it.
	Send(ctx context.Context, cfg map[string]any, m Message) (int, error)
	// DefaultRatePerMin returns this channel's official recommended per-minute delivery
	// cap, as default rate limit for newly created channel instances. Returns 0 if no
	// known limit.
	DefaultRatePerMin() int
	// SecretKeys returns config keys that are credentials. API echoes mask these keys'
	// values; on update receiving masked value preserves DB's original value. Only
	// implementation knows which fields count as credentials (e.g., WeCom's entire
	// webhook URL is credential, while DingTalk's only the secret within), so this
	// knowledge must come from channel, not guessed by upper layer.
	SecretKeys() []string
	// DestinationKeys returns config keys that determine "where message goes".
	//
	// Same security concern as SecretKeys: destination address and credentials are two
	// independent field sets; if "only change address, keep credentials" allowed,
	// anyone who can edit channel config could exfiltrate DB's real credentials to
	// their own server, rendering channel config masking meaningless.
	// See PrepareConfigUpdate.
	DestinationKeys() []string
}

// BuiltinChannels is the set of built-in channel implementations.
// These are the Go implementations that exist in this package.
// Keys are the channel kind identifiers.
var BuiltinChannels = map[string]Channel{
	KindDingTalk: dingTalkChannel{},
	KindFeishu:   feishuChannel{},
	KindWeCom:    weComChannel{},
	KindWebhook:  webhookChannel{},
	KindTelegram: telegramChannel{},
	KindEmail:    emailChannel{},
}

// registry is the runtime channel registry. It starts with BuiltinChannels
// and can be extended at startup from DB-configured channel types.
// Custom webhook variants (builtin=false) reuse the webhookChannel implementation.
var registry = make(map[string]Channel)

// RegisterChannel registers a channel implementation for a kind.
// Called at startup for builtins and for custom webhook variants loaded from DB.
func RegisterChannel(kind string, ch Channel) {
	registry[kind] = ch
}

// InitRegistry initializes the registry with built-in channels.
// Call this once at server startup before loading custom types from DB.
func InitRegistry() {
	for k, v := range BuiltinChannels {
		registry[k] = v
	}
}

// RegisterCustomWebhook registers a custom webhook variant that reuses the webhookChannel implementation.
// The kind must be unique and not conflict with builtins.
func RegisterCustomWebhook(kind string) {
	registry[kind] = webhookChannel{}
}

// Get gets channel implementation by type.
func Get(kind string) (Channel, bool) {
	c, ok := registry[kind]
	return c, ok
}

// ValidKind reports whether kind is a supported channel type.
func ValidKind(kind string) bool {
	_, ok := registry[kind]
	return ok
}

// Kinds returns all supported channel types, sorted alphabetically (for stable UI
// dropdown display).
func Kinds() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// BuiltinKinds returns only the built-in channel kinds (for validation).
func BuiltinKinds() []string {
	out := make([]string, 0, len(BuiltinChannels))
	for k := range BuiltinChannels {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PermanentError marks a delivery failure that shouldn't be retried: credential
// error, target rejection, invalid request body, etc. Retry only makes sense for
// transient faults (network jitter, rate limiting, peer 5xx); permanent failures
// never succeed no matter how many retries, and bury the real error in retry logs.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent marks err as permanent failure. Returns nil if err is nil,
// convenient to write as `return Permanent(someCheck())`.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// IsPermanent reports whether err chain carries permanent failure mark.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// ---- Config read helpers ----
//
// Channel configs come from DB JSONB columns, after encoding/json unmarshal are
// map[string]any, numbers are float64, arrays are []any. Below helpers unify
// this conversion and tolerate type deviations from users leaving fields empty in UI
// (e.g., entering port as string).

// cfgString gets string config item, trims leading/trailing whitespace — copy-paste
// from web forms easily brings it in.
func cfgString(cfg map[string]any, key string) string {
	v, ok := cfg[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// cfgInt gets integer config item, compatible with float64 (JSON default) and string.
func cfgInt(cfg map[string]any, key string) int {
	switch v := cfg[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

// cfgBool gets boolean config item, compatible with string "true"/"1".
func cfgBool(cfg map[string]any, key string) bool {
	switch v := cfg[key].(type) {
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "true" || s == "1" || s == "yes"
	default:
		return false
	}
}

// cfgStrings gets a string-list config item. JSON unmarshal gives []any for
// arrays, but older configs may store a single string; accept both.
func cfgStrings(cfg map[string]any, key string) []string {
	switch v := cfg[key].(type) {
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		return []string{s}
	case []string:
		out := make([]string, 0, len(v))
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	default:
		return nil
	}
}

// cfgMap gets a string map config item (e.g. webhook headers), accepting both
// map[string]any from JSON and map[string]string from tests.
func cfgMap(cfg map[string]any, key string) map[string]string {
	switch v := cfg[key].(type) {
	case map[string]string:
		if len(v) == 0 {
			return nil
		}
		out := make(map[string]string, len(v))
		for k, s := range v {
			out[k] = s
		}
		return out
	case map[string]any:
		if len(v) == 0 {
			return nil
		}
		out := make(map[string]string, len(v))
		for k, e := range v {
			if s, ok := e.(string); ok {
				out[k] = s
			}
		}
		return out
	default:
		return nil
	}
}