package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// weComMarkdownLimit is WeCom group bot markdown content's hard limit (bytes, not
// characters). This is the tightest limit among all six channels, and the main
// reason TruncateBytes exists.
const weComMarkdownLimit = 4096

// weComChannel implements WeCom group bot.
//
// Platform characteristics:
//   - Only auth via key in URL, no signature support — so webhook URL itself IS
//     the entire credential.
//   - markdown content limit 4096 **bytes**, over-limit rejects entire message
//     (not truncation). Chinese 3 bytes/char means body only ~1300 chars writeable,
//     MUST truncate client-side.
//   - Rate limit 20/min, also enforced by client-side rate limiting.
type weComChannel struct{}

func (weComChannel) Kind() string { return KindWeCom }

func (weComChannel) DefaultRatePerMin() int { return 20 }

// WeCom only has webhook as credential (key in URL), no signature support —
// entire address is the credential, no other fields need masking.
func (weComChannel) SecretKeys() []string { return []string{"webhook"} }

// WeCom only has webhook field, it's both destination AND credential, so no
// "credential leftover after changing address" concern.
func (weComChannel) DestinationKeys() []string { return []string{"webhook"} }

func (weComChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("missing webhook address")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("invalid webhook address: %w", err)
	}
	return nil
}

func (c weComChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	// Digest batch can be long (50 items × line each + prefix), 4096 bytes easy
	// to exceed. Truncate here not rely on platform rejection: rejection loses
	// whole batch, truncation at least delivers first N items.
	content, kept := markdownBody(m, weComMarkdownLimit)
	payload := map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"content": content},
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("parse WeCom response failed: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 45009 is API call rate limit — platform's rate limit window rolls,
		// backoff retry is valid, so explicitly mark retryable. Reaching here
		// means client's rate_per_min configured too aggressively; retry is
		// just safety net, real fix is lowering that channel's rate limit.
		if res.ErrCode == 45009 {
			return 0, fmt.Errorf("WeCom rate limited %d: %s", res.ErrCode, res.ErrMsg)
		}
		// 93000 is invalid webhook key — permanent failure, retry won't fix.
		return 0, Permanent(fmt.Errorf("WeCom returned error %d: %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}