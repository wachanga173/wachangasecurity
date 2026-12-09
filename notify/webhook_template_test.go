package notify

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// This file locks the generic webhook template's **capability boundary**.
//
// This is the ONLY place in the entire package where "user-provided string gets
// evaluated as code", so we must explicitly define what it CAN and CANNOT do,
// and lock those properties with tests — otherwise someone later adds a method
// to template context, or a function to FuncMap, capability surface silently
// expands, while diff looks like just a harmless small function.

// TestTemplateContextHasNoMethods is the most critical one.
//
// text/template calls exported methods ({{.Foo}} accesses both fields and
// methods). So if template context touches ANY type with exported methods,
// those methods get exposed to template authors. This feature's context is
// deliberately pure data (only exported fields, ZERO methods).
//
// If this fails: someone added a method to webhookTemplateData / webhookItem.
// Before allowing, think carefully whether that method could be used by a
// template to read something we don't want exposed.
func TestTemplateContextHasNoMethods(t *testing.T) {
	for _, v := range []any{webhookTemplateData{}, webhookItem{}} {
		typ := reflect.TypeOf(v)
		if n := typ.NumMethod(); n != 0 {
			var names []string
			for i := 0; i < n; i++ {
				names = append(names, typ.Method(i).Name)
			}
			t.Fatalf("%s exposes %d methods (%s): text/template can call them, " +
				"= opening those methods' capabilities to template authors", typ.Name(), n, strings.Join(names, ", "))
		}
	}
}

// TestTemplateFuncsAreMinimal locks the function set exposed to templates.
//
// Each extra function in FuncMap adds one capability. Currently only json /
// jsons, purpose is serializing values to JSON fragments — no file I/O, no
// network requests, no command execution.
func TestTemplateFuncsAreMinimal(t *testing.T) {
	var got []string
	for name := range webhookTemplateFuncs {
		got = append(got, name)
	}
	sort.Strings(got)
	want := []string{"json", "jsons"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("template function set changed: got %v, expected %v. Before adding " +
			"function confirm it doesn't expand capability surface (no file I/O, no " +
			"network requests, no command execution)", got, want)
	}
}

// TestTemplateCannotReachUnknownData covers out-of-bounds template access:
// accessing non-existent must error, not echo something; and error must not
// leak internal data.
func TestTemplateCannotReachUnknownData(t *testing.T) {
	_, err := renderWebhookBody(`{"x": {{.Environment}}, "y": {{.Env}}}`, singleMsg())
	if err == nil {
		t.Fatal("accessing non-existent field should error")
	}
	// Error must not contain real content from template context (vuln title/summary).
	for _, leak := range []string{"SQL injection", "param id"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("template error leaked message content %q: %v", leak, err)
		}
	}
}

// TestTemplateRenderFailsPermanently: template syntax error is a config error,
// retry won't fix. If classified as retryable, one bad template burns three
// backoff rounds every delivery.
func TestTemplateRenderFailsPermanently(t *testing.T) {
	cfg := map[string]any{
		"url":           "https://example.com/hook",
		"body_template": `{{.Items.`,
	}
	if err := (webhookChannel{}).Validate(cfg); err == nil {
		t.Fatal("template syntax error should be caught at save time")
	}
	// Even bypassing validation, delivery must classify as permanent failure,
	// not repeated retry.
	_, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("bad template should be permanent failure, got %v", err)
	}
}

// TestTemplateCanOnlyProduceJSON enforces "template output MUST be valid JSON".
// Incidentally blocks "use template to generate plain text to trigger other
// protocols" patterns.
func TestTemplateCanOnlyProduceJSON(t *testing.T) {
	// Valid template passes.
	ok := map[string]any{"url": "https://example.com/hook", "body_template": `{"t":{{json .Title}}}`}
	if err := (webhookChannel{}).Validate(ok); err != nil {
		t.Fatalf("valid template should pass validation: %v", err)
	}
	// Non-JSON output must be rejected (not sent as-is).
	bad := map[string]any{"url": "http://127.0.0.1:1/hook", "body_template": `not json {{.Count}}`}
	_, err := (webhookChannel{}).Send(context.Background(), bad, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("non-JSON output should be permanent failure, got %v", err)
	}
	if !strings.Contains(err.Error(), "valid JSON") {
		t.Errorf("error should mention JSON issue, got %v", err)
	}
}