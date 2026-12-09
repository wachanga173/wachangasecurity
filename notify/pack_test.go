package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// This file covers the "pack by whole items" fix: when digest message exceeds
// channel length limit, MUST truncate by WHOLE items and honestly report how
// many items didn't fit, so caller only marks those actually delivered.
//
// Previous approach: render full then truncate, then mark whole batch delivered:
// message's second half vanishes, but delivery history shows all success —
// vulns lost with no trace anywhere.

func TestMarkdownBodyPacksWholeItemsWithinByteLimit(t *testing.T) {
	// 200 Chinese digest items, guaranteed far over WeCom 4096 byte limit.
	m := batchMsg(200)
	body, kept := markdownBody(m, weComMarkdownLimit)

	if len(body) > weComMarkdownLimit {
		t.Fatalf("body %d bytes over limit %d", len(body), weComMarkdownLimit)
	}
	if !utf8.ValidString(body) {
		t.Fatal("body not valid UTF-8")
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("should only fit part (0 < kept < %d), got %d", len(m.Items), kept)
	}
	// Header must honestly say how many items in this message, how many
	// remaining — else readers think header number is the total.
	if !strings.Contains(body, "remaining") || !strings.Contains(body, "continue in next message") {
		t.Fatalf("header should state how many not included in this message:\n%s", body[:minInt(400, len(body))])
	}
	// Should only contain first kept items.
	for i := 0; i < kept; i++ {
		if !strings.Contains(body, "Vuln"+itoa(i+1)) {
			t.Fatalf("item %d should be in this message:\n%s", i+1, body)
		}
	}
	if strings.Contains(body, "Vuln"+itoa(kept+1)) {
		t.Fatalf("item %d should not appear (belongs to next batch)", kept+1)
	}
}

func TestMarkdownBodyKeepsEverythingWhenUnderLimit(t *testing.T) {
	m := batchMsg(3)
	body, kept := markdownBody(m, 0) // 0 = no limit
	if kept != len(m.Items) {
		t.Fatalf("no length limit should keep all, got kept=%d", kept)
	}
	if strings.Contains(body, "remaining") {
		t.Fatalf("no truncation should not show truncation notice:\n%s", body)
	}
}

func TestMarkdownBodyAlwaysKeepsAtLeastOneItem(t *testing.T) {
	// Budget too small for even one item should still send one (final truncation
	// catches it). Otherwise a single overlong vuln would permanently stall
	// entire batch: every claim fits nothing, every time sends nothing.
	m := batchMsg(5)
	_, kept := markdownBody(m, 50)
	if kept != 1 {
		t.Fatalf("should keep at least 1 item, got %d", kept)
	}
}

func TestMarkdownBodySingleReturnsOne(t *testing.T) {
	_, kept := markdownBody(singleMsg(), 4096)
	if kept != 1 {
		t.Fatalf("single message should report 1 delivered, got %d", kept)
	}
	// Empty message has no deliverable items.
	if _, k := markdownBody(Message{}, 4096); k != 0 {
		t.Fatalf("empty message should report 0, got %d", k)
	}
}

func TestTelegramPackingUsesRuneBudget(t *testing.T) {
	m := batchMsg(200)
	text, kept := telegramHTML(m)
	// Telegram limits by **character count**; using byte count would compress
	// Chinese messages to one third.
	if n := utf8.RuneCountInString(text); n > telegramTextLimit {
		t.Fatalf("body %d characters over limit %d", n, telegramTextLimit)
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("should only fit part, got %d", kept)
	}
	if !strings.Contains(text, "continue next") {
		t.Fatalf("should state remaining not included:\n%.300s", text)
	}
}

func TestFeishuPackingReportsKept(t *testing.T) {
	m := batchMsg(2000)
	_, kept := feishuCard(m)
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("card should only fit part, got %d", kept)
	}
}

func TestWebhookAndEmailReportAllItems(t *testing.T) {