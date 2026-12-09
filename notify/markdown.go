package notify

import (
	"fmt"
	"strings"
)

// This file is the shared "Markdown family" channel (DingTalk, WeCom) message rendering.
// Feishu uses card JSON, Telegram uses HTML, Email uses HTML, each rendered in their own adapters.

// maxAssetsShown is how many assets to list at most in a message. A vuln may anchor
// dozens of assets; listing all would overflow the message and have no info value —
// nobody reads the 4th+ domain in IM.
const maxAssetsShown = 3

// maxSummaryRunes is how many characters summary is compressed to. IM messages are
// "prompt to view details", not the report itself; full content is in the platform.
const maxSummaryRunes = 120

// markdownReservedBytes reserves space for message header (summary line + severity
// distribution + possible truncation notice) and footer (platform link). When packing
// the whole message, this part is deducted from budget to ensure header/footer don't
// get truncated — once they are, readers can't even see "which batch is this, how many
// more items hidden".
const markdownReservedBytes = 320

// markdownEscape escapes markdown metacharacters.
//
// Why mandatory: vuln title, summary, class, asset display names all come from
// **untrusted sources** — title and summary from model output (model reads target
// responses), asset URLs from scanned full URLs (including target-controlled query
// strings). Without escaping, a title like:
//
//	Login SQL Injection\n[Urgent: Click to Verify Account](http://attacker.tld)
//
// would render in security engineer's DingTalk/Feishu as **clickable external link**;
// and `![](http://attacker.tld/beacon)` would be fetched by client on render, leaking
// "this vuln was viewed" and reader's IP. Even non-malicious content, injected bold
// or blockquote could push severe vulns out of fold line.
//
// Escape set covers heading/link/emphasis/list/blockquote/strikethrough characters
// that change structure or produce clickable elements. `\` must be processed first,
// otherwise later-added backslashes get double-escaped.
func markdownEscape(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", `\*`,
		"_", `\_`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"!", `\!`,
		"#", `\#`,
		">", `\>`,
		"|", `\|`,
		"~", `\~`,
	)
	return replacer.Replace(s)
}

// markdownText compresses untrusted text to single line and escapes, for markdown body.
// Single-line is the other half besides escaping: newline itself can forge new list
// items or blockquotes, and escape chars can't stop it.
func markdownText(s string, maxRunes int) string {
	return markdownEscape(OneLine(s, maxRunes))
}

// markdownTitle returns message title (IM platform title bar / card title), content is
// **raw unescaped text**.
//
// Deliberately no escaping here: this title is shared by four rendering contexts —
// markdown body, telegram's HTML, feishu card's plain_text, and generic webhook's JSON
// and email subject. Each context has different escaping rules (markdown escaping in
// HTML leaves visible backslashes, in JSON pollutes data), so escaping must be done
// by each output end, see writeItem / feishuItemLines / telegramEscape. Previously
// added markdown escaping in shared function, resulted in `\(1\)` visible backslashes
// in telegram messages.
func markdownTitle(m Message) string {
	if m.Batch {
		return fmt.Sprintf("Vuln Summary · %d total", len(m.Items))
	}
	if len(m.Items) == 0 {
		return "Vuln Notification"
	}
	it := m.Items[0]
	return fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
}

// markdownBody renders message body, returns body and **actual number of items written**.
//
// Returned kept is actual delivered item count this delivery; caller marks only first
// kept as sent — items blocked by channel length limit must wait for next batch, not
// marked success together. This is the source of "silent loss": message truncated but
// delivery record shows all sent, nowhere to discover second half never sent.
//
// maxBytes<=0 means no limit.
func markdownBody(m Message, maxBytes int) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true)
		// Single message sends even if overlong (final truncation allows): partial
		// info for one vuln better than sending nothing.
		return TruncateBytes(b.String(), maxBytes), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[View all in platform](%s)\n", m.HomeURL)
	}
	kept := packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, byteSize, func(it Item, idx int) string {
		var b strings.Builder
		writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false)
		return b.String()
	})

	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false)
	}
	b.WriteString(footer)
	return TruncateBytes(b.String(), maxBytes), kept
}

// markdownBatchIntro renders summary message header: time window, count, and severity
// distribution. With these, recipients can judge if this batch needs immediate action
// without clicking into platform.
//
// items is **actually packed** items, total is batch's expected total. When they differ,
// must explicitly say "how many more in next message" — otherwise readers think the
// header number is the total, while the rest never sent don't exist in UI.
func markdownBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**Last %d minutes: %d new vulns**", m.WindowMinutes, total)
	} else {
		fmt.Fprintf(&b, "**%d new vulns**", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, "(showing first %d, remaining %d continue in next message)", len(items), extra)
	}
	// Show severity distribution so readers see at a glance if criticals exist. Only
	// count items **actually in this message**, ensuring "Critical 3" matches items
	// countable below.
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " · "))
	}
	b.WriteString("\n\n")
	return b.String()
}

// writeItem renders a single vuln item.
//
// prefix for summary list numbering; single=true renders full version (with summary
// and backlink), summary list renders single-line only — otherwise 50-item summary
// becomes a long document.
//
// All external content (title/class/assets/summary) go through markdownText:
// single-line + escape. Backlink is admin-configured public_base_url concatenated,
// not untrusted, and must be clickable link, so output raw.
func writeItem(b *strings.Builder, it Item, prefix string, single bool) {
	line := fmt.Sprintf("%s**%s · %s**", prefix, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if !single {
		// Summary mode: single line, compressed assets and summary appended.
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " — " + strings.Join(extras, " · ")
		}
		b.WriteString(line + "\n")
		return
	}
	b.WriteString(line + "\n")
	if it.IsStatusChange() {
		fmt.Fprintf(b, "**Status changed**:%s → %s\n",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "**Type**:%s\n", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, "**Assets**:%s\n", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			fmt.Fprintf(b, "**Summary**:%s\n", s)
		}
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View Details](%s)\n", it.DetailURL)
	}
}