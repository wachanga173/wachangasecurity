package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// allowLocalTargets decides whether to allow delivering messages to loopback /
// link-local addresses.
//
// Default deny. These address ranges are not where IM bots or public mail servers
// live, but what they CAN reach is sensitive: another service's admin port on same
// machine, and cloud metadata endpoint (169.254.169.254, readable instance
// credentials). Delivery address is admin-configured, but a hijacked admin session
// via XSS/CSRF, or a second person sharing same JWT, could exfiltrate response
// content by modifying config — doJSON writes first 200 bytes of 4xx/5xx response
// bodies to last_error, and delivery history API echoes it back, creating a
// semi-blind read primitive.
//
// But "local SMTP relay" (postfix on 127.0.0.1:25) is a common self-hosted email
// config; blanket ban would block users. So leave an explicit escape hatch instead
// of hardcoding allow: set WACHANGA_NOTIFY_ALLOW_LOCAL=1 to allow.
//
// Exported as AllowLocalTargetsEnv so tests can explicitly enable it — this package
// and server package tests heavily use 127.0.0.1 httptest fake receivers, all
// blocked by guard without it.
const AllowLocalTargetsEnv = "WACHANGA_NOTIFY_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP reports whether target IP belongs to "default deny delivery"
// address ranges.
//
// Only rejects loopback, link-local (including cloud metadata 169.254.169.254),
// unspecified, and multicast. **Does NOT reject** RFC1918 private: internal
// self-hosted Mattermost / SMTP relay is a very common legitimate use case;
// blocking them all would make feature unusable in real environments. This
// trade-off is deliberate — guard must block truly sensitive targets while not
// breaking normal deployments.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// IPv4-mapped IPv6 (::ffff:127.0.0.1) must revert to IPv4 before check,
	// otherwise bypasses.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial is http.Transport dialer's Control hook, checks target address
// at **connection establishment time**.
//
// Why at dial time not just config-save validation: this is the ultimate point of
// enforcement. It simultaneously covers two config-validation bypasses — DNS
// rebinding (resolves to public IP at validation, internal IP at actual connect)
// and redirects (though we reject cross-host redirects, same-host redirect could
// still point path elsewhere).
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot resolve target address %q", host)
	}
	if isBlockedDialIP(ip) {
		return fmt.Errorf("reject delivery to loopback/link-local address %s (if delivery to local service needed, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

// notifyTransport adds only a dial guard on top of default Transport.
// Uses Clone to preserve all default tuning (conn pool, HTTP/2, timeouts, proxy,
// etc.), avoid changing other behaviors just to add one check.
var notifyTransport = func() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{}
	}
	clone := t.Clone()
	clone.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	return clone
}()

// httpClient is shared client for all channel deliveries.
//
// Deliberately does **NOT** reuse project's global outbound proxy (server-side
// GlobalProxy): that proxy is for pentest target traffic, often unstable tunnels;
// notification availability shouldn't be held hostage by target network jitter.
// IM push direct connect is fine. Timeout 15s — anything slower is effectively
// faulty.
//
// Reject cross-host redirects: this feature's delivery addresses are all "single
// fixed endpoint" form, normally no redirect to other host; but these platforms'
// credentials (DingTalk access_token, WeCom key, Feishu hook_id, Telegram
// /bot<token>/) are **IN THE URL**, following cross-host redirect = handing
// credentials to redirect target. Same-host redirects (e.g., trailing slash) still
// allowed.
var httpClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: notifyTransport,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("reject cross-host redirect (%s → %s)", via[0].URL.Host, req.URL.Host)
		}
		return nil
	},
}

// respBodyLimit limits response body read size. Peer may return huge content on
// error; we only need status code and short error description for delivery history.
const respBodyLimit = 8 << 10

// doJSON makes one request and returns response body (length-limited).
//
// payload nil sends empty body (for GET or platforms not requiring body).
// headers keys/values appended as-is, for generic webhook custom headers.
//
// Error classification is this function's core duty: network failures and
// 5xx/408/429 are "retryable"; other 4xx are "permanent failure" — retrying a
// 403 just prints same error 3 times in logs.
func doJSON(ctx context.Context, method, url string, headers map[string]string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			// Serialization failure is local bug (config field type wrong), retry
			// won't fix.
			return nil, Permanent(fmt.Errorf("build request body failed: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		// URL illegal — usually user typed address wrong, permanent failure.
		// Also don't leak err here: url.Parse error text contains full address.
		return nil, Permanent(fmt.Errorf("request address illegal: %s", redactRequestTarget(url)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		// Connection refused, DNS failure, timeout — mostly transient, let
		// backoff retry handle.
		//
		// Error text MUST be sanitized before returning. Reason: httpClient.Do
		// returns *url.Error, its Error() is `Op "FULL_URL": underlying error`,
		// and these platforms' credentials are **IN THE URL** (DingTalk
		// access_token, WeCom key, Feishu hook_id, Telegram /bot<token>/).
		// Without sanitizing, credentials would leak through this error to four
		// places: notification_deliveries last_error (plaintext in DB), delivery
		// history API response (**bypassing channel config masking**), server logs,
		// and test send API's 502 text to frontend.
		return nil, fmt.Errorf("request failed: %s", redactTransportError(err))
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if readErr != nil {
		return nil, fmt.Errorf("read response failed: %w", readErr)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	// 429 (rate limit) and 408 (timeout) worth retry; other 4xx are config or
	// auth issues, retry pointless.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, fmt.Errorf("peer rate limited or timeout (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("peer service error (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	return nil, Permanent(fmt.Errorf("peer rejected request (HTTP %d): %s", resp.StatusCode, snippet(raw)))
}

// snippet compresses response body to one short line for error messages. Response
// may contain newlines and lots of whitespace; directly stuffing into last_error
// would break delivery history page layout.
func snippet(raw []byte) string {
	return OneLine(string(raw), 200)
}

// redactRequestTarget compresses delivery address to "scheme://host/…" for error
// messages.
//
// This is the ONLY address sanitization dialect in this package, deliberately
// made **aggressive enough**: only scheme and host kept, everything else
// discarded. Reason: no "generic AND safe" way to judge which URL segment is
// credential:
//
//	DingTalk   credential in query      /robot/send?access_token=xxx
//	WeCom      credential in query      /cgi-bin/webhook/send?key=xxx
//	Feishu     credential in **path end** /open-apis/bot/v2/hook/<hook_id>
//	Telegram   credential in **path mid** /bot<token>/sendMessage
//
// Trying to "keep only useful parts" would require per-channel patches, and
// missing any one is a credential leak. Keeping host is enough for troubleshooting
// (DNS not resolving, can't connect, cert mismatch all locatable); specific bot
// identified by channel config's masked suffix hint.
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(address unparseable)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// redactTransportError strips address from transport-layer error, keeps only
// underlying cause.
//
// *url.Error structure is {Op, URL, Err}, Error() prints URL too. Here we
// explicitly take Err field, bypassing its Error() — more reliable than
// post-hoc string replacement, because replacement must correctly handle all
// URL encoding/escaping variants, easy to miss.
func redactTransportError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: unknown error", uerr.Op, host)
	}
	// Non-*url.Error (e.g., redirect policy errors) may also carry address,
	// uniformly sanitize.
	return redactURLsInText(err.Error())
}

// redactURLsInText replaces http(s) addresses in a text with sanitized form.
//
// Fallback for errors without structured fields (redirect policy errors, third-
// party lib custom errors). Only recognizes http/https prefix, splits on
// whitespace and quotes — addresses don't contain those.
func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}