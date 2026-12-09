package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateBytesKeepsValidUTF8(t *testing.T) {
	// This is the package's most critical invariant. WeCom limits by **bytes**,
	// Chinese 3 bytes/char, any byte-hard-cut implementation chops Chinese chars
	// in half, produces invalid UTF-8 rejected by platform. Use various mixed
	// Chinese/English inputs of coprime lengths to hit every possible cut point.
	inputs := []string{
		"Chinese test content",
		"mixed content content",
		"a中b文c测d试e",
		"🔴🟠🟡🔵", // 4-byte emoji, wrong cut more obvious
		strings.Repeat("vuln", 100),
	}
	for _, in := range inputs {
		for max := 1; max <= len(in)+2; max++ {
			got := TruncateBytes(in, max)
			if !utf8.ValidString(got) {
				t.Fatalf("input %q max=%d: produced invalid UTF-8 %q", in, max, got)
			}
			if len(got) > max {
				t.Fatalf("input %q max=%d: result %d bytes exceeds limit", in, max, len(got))
			}
			// Untruncated must not change content.
			if len(in) <= max && got != in {
				t.Fatalf("input %q max=%d: under limit but changed content -> %q", in, max, got)
			}
		}
	}
}

func TestTruncateBytesZeroMeansUnlimited(t *testing.T) {
	long := strings.Repeat("x", 10000)
	if got := TruncateBytes(long, 0); got != long {
		t.Fatal("max=0 should mean unlimited")
	}
	if got := TruncateBytes(long, -5); got != long {
		t.Fatal("max<0 should mean unlimited")
	}
}

func TestTruncateBytesEllipsisBudget(t *testing.T) {
	// max smaller than ellipsis itself must not exceed limit by appending ellipsis.
	got := TruncateBytes("abcdefgh", 1)
	if len(got) > 1 {
		t.Fatalf("max=1 result %q length %d exceeds limit", got, len(got))
	}
	// Normal case should have ellipsis.
	if got := TruncateBytes("abcdefgh", 5); !strings.HasSuffix(got, ellipsis) {
		t.Fatalf("expected ellipsis, got %q", got)
	}
}

func TestTruncateRunesCountsCharactersNotBytes(t *testing.T) {
	// Difference in measurement from TruncateBytes must be preserved: telegram
	// limits by characters, using byte count would cut Chinese messages to one
	// third.
	s := "一二三四五六七八九十"
	got := TruncateRunes(s, 5)
	if n := utf8.RuneCountInString(got); n != 5 {
		t.Fatalf("expected 5 characters, got %d (%q)", n, got)
	}
	// Same string with byte measure should be visibly shorter.
	if utf8.RuneCountInString(TruncateBytes(s, 5)) >= 5 {
		t.Fatal("byte measure should not produce same character count as character measure")
	}
}

func TestOneLineCollapsesWhitespace(t *testing.T) {
	got := OneLine("line1\n\nline2\ttab   multiple spaces", 0)
	if strings.ContainsAny(got, "\n\t") {
		t.Fatalf("should collapse all whitespace, got %q", got)
	}
	if strings.Contains(got, "  ") {
		t.Fatalf("should not retain consecutive spaces, got %q", got)
	}
	// Truncated still must be readable and valid.
	got = OneLine("1234567890", 4)
	if n := utf8.RuneCountInString(got); n != 4 {
		t.Fatalf("expected 4 chars, got %d (%q)", n, got)
	}
}

func TestTruncateHTMLNeverCutsTagInHalf(t *testing.T) {
	// Direct HTML truncation produces `<a href="htt` fragments, platform
	// rejects entire message.
	s := `<b>Title</b>bodybodybody<a href="https://example.com/very/long/path">View Details</a>`
	for max := 1; max <= utf8.RuneCountInString(s)+2; max++ {
		got := TruncateHTML(s, max)
		if n := utf8.RuneCountInString(got); max > 0 && n > max {
			t.Fatalf("max=%d: result %d chars exceeds limit", max, n)
		}
		// Tail must not have unclosed `<` (i.e., `<` appears but no `>` after it in tail).
		if lt := strings.LastIndex(got, "<"); lt >= 0 && !strings.Contains(got[lt:], ">") {
			t.Fatalf("max=%d: trailing tag cut -> %q", max, got)
		}
	}
}