package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// telegramTextLimit is telegram sendMessage's text field limit (character count).
const telegramTextLimit = 4096

// telegramChannel implements telegram Bot API.
//
// Platform characteristics:
//   - Auth entirely in URL path (/bot<token>/sendMessage), no signature needed.
//   - Uses HTML parse mode instead of MarkdownV2: MarkdownV2 requires escaping
//     `_*[]()~`>#+-=|{}.!` 18 chars, miss one and whole message rejected; HTML
//     only needs & < > three.
//   - Business errors also hidden in HTTP 200, distinguished by ok field.
type telegramChannel struct{}

func (telegramChannel) Kind() string { return KindTelegram }

// Telegram private chat ~1/sec, group 20/min. Use conservative value.
func (telegramChannel) DefaultRatePerMin() int { return 20 }

// Bot Token is full credential; chat_id is just recipient, not secret (having it
// without Token can't send messages).
func (telegramChannel) SecretKeys() []string { return []string{"bot_token"} }

// base_url determines which API endpoint Token goes to (e.g., self-hosted proxy
// for China network). Changing it must re-declare Token.
func (telegramChannel) DestinationKeys() []string { return []string{"base_url"} }

func (telegramChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "bot_token") == "" {
		return errors.New("missing Bot Token")
	}
	if cfgString(cfg, "chat_id") == "" {
		return errors.New("missing Chat ID")
	}
	if base := cfgString(cfg, "base_url"); base != "" {
		if err := validateHTTPURL(base); err != nil {
			return fmt.Errorf("invalid API address: %w", err)
		}
	}
	return nil
}

func (c telegramChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := telegramEndpoint(cfg)
	if err != nil {
		return 0, Permanent(err)
	}
	text, kept := telegramHTML(m)
	payload := map[string]any{
		"chat_id":                  cfgString(cfg, "chat_id"),
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": false,
	}
	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		OK          bool   `json:"ok"`
		ErrorCode   int    `json:"error_code"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("parse telegram response failed: %w (%s)", err, snippet(raw))
	}
	if res.OK {
		return kept, nil
	}
	// 429 is rate limit, backoff retry valid; others (400 bad params, 401 bad
	// token, 403 blocked, 404 chat not found) are config issues, retry won't
	// fix.
	if res.ErrorCode == 429 {
		return 0, fmt.Errorf("telegram rate limited: %s", res.Description)
	}
	return 0, Permanent(fmt.Errorf("telegram returned error %d: %s", res.ErrorCode, res.Description))
}

// telegramEndpoint builds sendMessage URL. base_url empty uses official API,
// non-empty for self-hosted Bot API proxy (common need for China network).
func telegramEndpoint(cfg map[string]any) (string, error) {
	base := cfgString(cfg, "base_url")
	if base == "" {
		base = "https://api.telegram.org"
	}
	base = strings.TrimSuffix(base, "/")
	token := cfgString(cfg, "bot_token")
	raw := base + "/bot" + token + "/sendMessage"
	u, err := url.Parse(raw)
	if err != nil {
		// Don't leak err: address contains Bot Token, shouldn't echo addr at
		// this point either.
		return "", fmt.Errorf("build API address failed (API address:%s)", redactRequestTarget(base))
	}
	return u.String(), nil
}

// telegramHTML renders HTML body, returns body and actual item count written
// (see Channel.Send).
func telegramHTML(m Message) (string, int) {
	var b strings.Builder
	b.WriteString("<b>" + telegramEscape(markdownTitle(m)) + "</b>\n")
	if m.Batch {
		// Telegram's limit is **character count**, so pack by runes too.
		footer := ""
		if m.HomeURL != "" {
			footer = fmt.Sprintf("\n\n<a href=\"%s\">View all in platform</a>", telegramEscapeAttr(m.HomeURL))
		}
		kept := packItemCount(m.Items, telegramTextLimit, telegramReservedRunes, footer, runeSize, func(it Item, idx int) string {
			return telegramBatchLine(it, idx+1)
		})
		items := m.Items[:kept]
		b.Reset()
		b.WriteString("<b>" + telegramEscape(telegramBatchTitle(m, items, len(m.Items))) + "</b>")
		for i, it := range items {
			b.WriteString("\n" + telegramEscape(telegramBatchLine(it, i+1)))
		}
		b.WriteString(footer)
		return TruncateHTML(b.String(), telegramTextLimit), kept
	}
	if len(m.Items) == 0 {
		return b.String(), 0
	}
	it := m.Items[0]
	if it.IsStatusChange() {
		b.WriteString(fmt.Sprintf("\n<b>Status changed</b>:%s → %s",
			telegramEscape(StatusLabel(it.FromStatus)), telegramEscape(StatusLabel(it.ToStatus))))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		b.WriteString("\n<b>Type</b>:" + telegramEscape(it.VulnClass))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		b.WriteString("\n<b>Assets</b>:" + telegramEscape(a))
	}
	if s := OneLine(it.Summary, maxSummaryRunes); s != "" {
		b.WriteString("\n<b>Summary</b>:" + telegramEscape(s))
	}
	if it.DetailURL != "" {
		b.WriteString(fmt.Sprintf("\n\n<a href=\"%s\">View Details</a>", telegramEscapeAttr(it.DetailURL)))
	}
	return TruncateHTML(b.String(), telegramTextLimit), 1
}

// telegramReservedRunes reserves space for message title and possible
// truncation notice (by character count).
const telegramReservedRunes = 160

// telegramBatchLine renders one item in digest (unescaped, caller escapes uniformly).
func telegramBatchLine(it Item, idx int) string {
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		return fmt.Sprintf("%d. %s · %s — %s", idx, SeverityLabel(it.Severity), it.Title(), a)
	}
	return fmt.Sprintf("%d. %s · %s", idx, SeverityLabel(it.Severity), it.Title())
}

// telegramBatchTitle renders digest message title. Count uses **items actually
// in this message**, not batch total — otherwise readers think header number is
// the total.
func telegramBatchTitle(m Message, items []Item, total int) string {
	title := fmt.Sprintf("Vuln Summary · %d total", total)
	if extra := total - len(items); extra > 0 {
		title += fmt.Sprintf("(showing first %d, remaining %d continue next)", len(items), extra)
	}
	if m.WindowMinutes > 0 {
		title = fmt.Sprintf("Last %d minutes · %s", m.WindowMinutes, title)
	}
	return title
}

// telegramEscape escapes HTML text content.
// telegram only recognizes these three entities; escaping existing entities like
// &amp; again is DESIRED: we want to display raw characters, not let user inject
// HTML.
func telegramEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// telegramEscapeAttr escapes HTML attribute value. Beyond text escaping, must
// also handle quotes — URL with quote would prematurely close href attribute,
// turning rest into injection point.
func telegramEscapeAttr(s string) string {
	s = telegramEscape(s)
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}