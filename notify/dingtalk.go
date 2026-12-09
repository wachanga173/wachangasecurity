package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"
)

// dingTalkChannel implements DingTalk custom bot.
//
// Platform characteristics (determine implementation choices here):
//   - Per-bot rate limit 20/min, excess silently dropped (HTTP may still 200),
//     so rate limiting MUST be client-side, see DefaultRatePerMin.
//   - Security settings: choose one of signature / custom keywords / IP whitelist.
//     Signature is only content-independent option, so only support signature
//     (also supports all-three-disabled bare webhook).
//   - Success/failure both return HTTP 200, distinguish by body's errcode —
//     not checking errcode records delivery failure as success.
type dingTalkChannel struct{}

func (dingTalkChannel) Kind() string { return KindDingTalk }

func (dingTalkChannel) DefaultRatePerMin() int { return 20 }

// DingTalk's webhook URL contains access_token, itself IS the credential, so
// entire URL masked.
func (dingTalkChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// Target is DingTalk's webhook URL itself; changing address must re-declare
// signature secret for new address.
func (dingTalkChannel) DestinationKeys() []string { return []string{"webhook"} }

func (dingTalkChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing webhook address")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid webhook address: %w", err)
	}
	return nil
}

// Send delivers one message. Uses ActionCard (with button) when backlink
// exists and single item; otherwise uses markdown.
func (c dingTalkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	hook := cfgString(cfg, "webhook")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := dingTalkSignedURL(hook, cfgString(cfg, "secret"), time.Now())
	if err != nil {
		return 0, Permanent(err)
	}

	title := markdownTitle(m)
	// DingTalk markdown body has no explicit byte limit, but still guard against
	// evidence fields exploding.
	text, kept := markdownBody(m, 20000)

	var payload any
	if !m.Batch && len(m.Items) == 1 && m.Items[0].DetailURL != "" {
		payload = map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title":          title,
				"text":           text,
				"btnOrientation": "0",
				"singleTitle":    "View Details",
				"singleURL":      m.Items[0].DetailURL,
			},
		}
	} else {
		payload = map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"title": title, "text": text},
		}
	}

	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	// DingTalk hides business errors in 200 response.
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("parse DingTalk response failed: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 301000 is signature verification failure, 310000 is keyword mismatch —
		// both are config errors, retry won't fix.
		return 0, Permanent(fmt.Errorf("DingTalk returned error %d: %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}

// dingTalkSignedURL appends timestamp and sign params to webhook per official
// signature rules.
//
// Rule: string-to-sign = timestamp + "\n" + secret, HMAC-SHA256 **key is also
// secret**, result base64 then URL-encoded. timestamp is milliseconds. Empty
// secret returns URL unchanged, supporting bots without signature enabled.
func dingTalkSignedURL(hook, secret string, now time.Time) (string, error) {
	if secret == "" {
		return hook, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	u, err := url.Parse(hook)
	if err != nil {
		// Don't leak err: url.Parse's error text contains full address (with
		// access_token).
		return "", fmt.Errorf("parse webhook address failed: %s", redactRequestTarget(hook))
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// validateHTTPURL validates address usable, protocol supported, and does
// internal check on literal IP targets.
//
// Two key points:
//
//  1. **Error messages MUST be sanitized**. url.Parse returns *url.Error, its
//     Error() contains **FULL ORIGINAL ADDRESS**, and these platforms' addresses
//     embed credentials (DingTalk access_token, WeCom key, Telegram bot token,
//     Feishu hook id). Previously returned err directly, so "malformed address"
//     error leaked credentials to test API 400 response, every delivery's
//     last_error in DB, server logs, and delivery history API.
//
//  2. **Literal IP checked for internal immediately**, domain left to dial time
//     (blockInternalDial is ultimate enforcement, also covers DNS rebinding).
//     Here done once to give hint at config save, not wait for first delivery
//     failure.
//
// Protocol restriction is defensive: file:///gopher:// etc. would cause
// http.Client unexpected behavior (though blocked by scheme check, no reason to
// open this surface).
func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("address unparseable (%s)", redactRequestTarget(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("only http/https supported, got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("missing hostname")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && isBlockedDialIP(ip) && !allowLocalTargets() {
		return fmt.Errorf("reject delivery to loopback/link-local address %s (if delivery to local service needed, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	return nil
}