package notify

import (
	"strings"
	"unicode/utf8"
)

const ellipsis = "…"

// TruncateBytes truncates s to at most max bytes, ensuring the result is valid
// UTF-8 and doesn't cut characters in half.
//
// Why must cut on character boundary: WeCom group bot markdown has 4096 **byte**
// hard limit (not character count), and Chinese characters are 3 bytes each.
// Direct byte slicing would chop Chinese characters in half, producing invalid
// UTF-8 — platform either rejects entire message or displays as garbage blocks.
// Our approach: start from budget position, step back to nearest rune start
// byte (utf8.RuneStart detects continuation bytes 0b10xxxxxx).
//
// max<=0 means no limit. Truncated result gets ellipsis appended, unless max
// is too small to fit ellipsis.
func TruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget := max - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		// max smaller than ellipsis itself: drop ellipsis, hard truncate,
		// to avoid result exceeding max.
		budget = max
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// OneLine compresses multi-line text to single line: collapses all whitespace,
// then truncates by character count.
// Used for IM message title lines — summaries often have newlines, directly
// putting in table/title breaks layout.
// max<=0 means no length limit.
func OneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	return TruncateRunes(s, max)
}

// TruncateRunes truncates s to at most max characters (not bytes), appending
// ellipsis if truncated.
// max<=0 means no limit.
//
// Difference from TruncateBytes is platform convention: WeCom limits by bytes,
// Telegram limits by characters. Using wrong measure won't error, but will
// cut Chinese messages far shorter than limit (Chinese 1 char = 3 bytes,
// byte-cutting 4096 leaves only ~1365 chars), so both functions must be
// kept and selected per channel.
func TruncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + ellipsis
}

// TruncateHTML truncates HTML fragment by character count, ensuring no
// half-tags are produced.
//
// Direct HTML truncation produces `<a href="htt` fragments; platform parser
// either rejects entire message or swallows subsequent body as attribute
// value. Our approach: first truncate by characters, then check if tail has
// unclosed `<`, if so back up to before it.
//
// No tag balancing (adding </b> etc.): Telegram's HTML parser auto-closes
// unclosed tags, while implementing balancing ourselves requires handling
// quoted attributes, comments, self-closing tags — complexity outweighs
// benefit.
func TruncateHTML(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	cut := TruncateRunes(s, max)
	// If tail is a `<`-started fragment (last `<` has no `>` after it),
	// back up to before that `<`.
	if lt := strings.LastIndex(cut, "<"); lt >= 0 && !strings.Contains(cut[lt:], ">") {
		cut = cut[:lt]
	}
	// If tail is a truncated HTML entity (e.g., `&amp;` cut to `&amp`),
	// also back up. Entity fragments in an entity-only parser can cause
	// **entire message** rejection — a single over-length digest message
	// is common enough, not worth losing entire notification for.
	if amp := strings.LastIndex(cut, "&"); amp >= 0 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	return cut
}

// packItemCount calculates how many items fit completely within budget,
// for digest messages packed by whole items.
//
// Why pack by whole items instead of render-then-truncate: truncation makes
// second half of items vanish, but their delivery records still marked as
// sent — message doesn't show it, delivery history doesn't show it, vulns
// just disappear. Packing by whole items leaves unfitted items in DB as
// next batch; caller gets kept = actual items delivered this message.
//
// Params: maxSize<=0 means no limit; reserve for message header/footer;
// size measures length (different platforms: WeCom/DingTalk by bytes,
// Telegram by characters — using wrong measure doesn't error, just makes
// Chinese messages compress far below limit);
// render produces item idx's actual text — length varies by content, can't
// estimate.
//
// Returns at least 1 (if any items remain). Single extreme-length item still
// sent (final truncation catches it), else one overlong vuln stalls entire
// batch permanently.
func packItemCount(items []Item, maxSize, reserve int, footer string, size func(string) int, render func(Item, int) string) int {
	if maxSize <= 0 {
		return len(items)
	}
	budget := maxSize - reserve - size(footer)
	if budget < 0 {
		budget = 0
	}
	used := 0
	for i, it := range items {
		used += size(render(it, i))
		if used > budget && i > 0 {
			return i
		}
	}
	return len(items)
}

// byteSize / runeSize are the two measurement modes for packItemCount,
// named to avoid bare func(s string) int closures at call sites, making
// it clear which measure is used.
func byteSize(s string) int { return len(s) }
func runeSize(s string) int { return utf8.RuneCountInString(s) }

// assetLine renders asset list into one display line, omitting excess beyond
// limit and noting total count.
// A vuln may anchor dozens of assets; listing all would overflow message.
func assetLine(assets []string, limit int) string {
	if len(assets) == 0 {
		return ""
	}
	if limit <= 0 || len(assets) <= limit {
		return strings.Join(assets, "、")
	}
	return strings.Join(assets[:limit], "、") + " 等 " + itoa(len(assets)) + " 个"
}

// itoa is strconv.Itoa shortcut, only used for concatenating display text,
// avoids importing strconv everywhere.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}