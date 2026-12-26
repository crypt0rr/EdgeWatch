package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/crypt0rr/edgewatch/internal/engine"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
)

const (
	discordExample = "discord://token@id"
	zulipExample   = "zulip://mail:key@target.example/?stream=foo&topic=bar"
	ntfyExample    = "ntfy://target.example/alerts"
)

// ntfyMessageLimit is the default message-size-limit of an ntfy server.
const ntfyMessageLimit = 4096

// acceptedBy answers as the provider does when it accepts a message.
func acceptedBy(provider string) http.HandlerFunc {
	if provider == "discord" {
		return answerWith(http.StatusNoContent, "")
	}
	return answerWith(http.StatusOK, telegramSuccess)
}

func manyChanges(count int) model.Event {
	event := model.Event{Type: "changes-detected", Job: "edge", ScanID: "scan-1", CreatedAt: time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC)}
	for index := range count {
		event.Changes = append(event.Changes, model.Change{Kind: "port", Target: fmt.Sprintf("host-%03d.example", index), Protocol: "tcp", Port: 443, Old: "not-open", New: "open", Severity: "warning"})
	}
	event.Changes[count-1].Severity = "critical"
	return event
}

// receivedText returns the text of a message as the provider shows it.
func receivedText(t *testing.T, provider string, r *http.Request) string {
	t.Helper()
	switch provider {
	case "discord":
		return discordText(t, r)
	case "zulip":
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		return r.PostForm.Get("content")
	case "ntfy":
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if len(body) >= ntfyMessageLimit {
			t.Errorf("ntfy receives %d bytes, which some versions do not accept as a message", len(body))
		}
		return string(body)
	}
	var payload struct {
		Text      string `json:"text"`
		ParseMode string `json:"parse_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		t.Error(err)
	}
	if payload.ParseMode != "HTML" {
		t.Errorf("parse mode = %q, want HTML", payload.ParseMode)
	}
	return html.UnescapeString(regexp.MustCompile(`</?b>`).ReplaceAllString(payload.Text, ""))
}

// An alert with many changes reaches the providers that refuse a long
// message: the test sends it through their own code and applies the limits of
// Discord, of Telegram, 4096 UTF-16 units including the title, and of ntfy to
// what they receive.
func TestAlertWithManyChangesFitsTheProvider(t *testing.T) {
	server := newProviderServer(t)
	policy := destinationTestPolicy(t)
	for _, tc := range []struct {
		provider, rawURL string
		changes          int
		late             bool
		shortened        bool
	}{
		{"discord", discordExample, 13, false, false},
		{"discord", discordExample, 95, false, false},
		{"discord", discordExample, 300, false, true},
		{"discord", discordExample, 300, true, true},
		{"telegram", telegramOneChat, 10, false, false},
		{"telegram", telegramOneChat, 100, false, true},
		{"telegram", telegramOneChat, 300, false, true},
		{"telegram", telegramOneChat, 300, true, true},
		{"zulip", zulipExample, 100, false, false},
		{"zulip", zulipExample, 300, false, true},
		{"zulip", zulipExample, 300, true, true},
		{"ntfy", ntfyExample, 40, false, false},
		{"ntfy", ntfyExample, 200, false, true},
		{"ntfy", ntfyExample, 200, true, true},
	} {
		name := fmt.Sprintf("%s, %d changes, late = %t", tc.provider, tc.changes, tc.late)
		var text string
		server.set(false, func(w http.ResponseWriter, r *http.Request) {
			text = receivedText(t, tc.provider, r)
			acceptedBy(tc.provider)(w, r)
		})
		event := manyChanges(tc.changes)
		now := event.CreatedAt.Add(time.Minute)
		if tc.late {
			now = event.CreatedAt.Add(3 * time.Hour)
		}
		if err := sendInProcessWithPolicy(context.Background(), tc.rawURL, alertMessage(event, now, messageLimit(tc.rawURL)), policy); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if tc.provider == "telegram" {
			if units := len(utf16.Encode([]rune(text))); units > 4096 {
				t.Errorf("%s: Telegram receives %d characters", name, units)
			}
			text = strings.TrimPrefix(text, "EdgeWatch\n")
		}
		if !strings.HasPrefix(text, fmt.Sprintf("🔴 EdgeWatch: %d baseline changes confirmed\nJob: edge\nScan: scan-1\n- [", tc.changes)) {
			t.Errorf("%s: the message does not start with its headline: %.200q", name, text)
		}
		if !strings.Contains(text, fmt.Sprintf("- [critical] host-%03d.example", tc.changes-1)) {
			t.Errorf("%s: the message leaves out the critical change", name)
		}
		omitted := fmt.Sprintf("\nand %d more changes (see the console)", tc.changes-strings.Count(text, "\n- ["))
		if strings.Contains(text, omitted) != tc.shortened {
			t.Errorf("%s: the message ends with %q, want shortened = %t", name, text[max(0, len(text)-100):], tc.shortened)
		}
		if strings.HasSuffix(text, "\nRaised at 2026-12-01 08:30 UTC") != tc.late {
			t.Errorf("%s: the message ends with %q", name, text[max(0, len(text)-100):])
		}
	}
}

// The delivery of a queued alert applies the limit of its destination.
func TestQueuedAlertWithManyChangesIsDelivered(t *testing.T) {
	server := newProviderServer(t)
	for provider, rawURL := range map[string]string{"discord": discordExample, "ntfy": ntfyExample, "telegram": telegramOneChat} {
		var text string
		server.set(false, func(w http.ResponseWriter, r *http.Request) {
			text = receivedText(t, provider, r)
			acceptedBy(provider)(w, r)
		})
		ctx := context.Background()
		notifier, db, _, _ := twoTenantNotifier(t)
		created, err := defaultNotifier(notifier).createManaged(ctx, provider, rawURL, true, nil)
		if err != nil {
			t.Fatal(err)
		}
		event := manyChanges(300)
		event.TenantID, event.CreatedAt = store.DefaultTenantID, time.Now().UTC()
		if err := db.System().QueueEvent(ctx, managedKey(created.ID, created.Revision), event); err != nil {
			t.Fatal(err)
		}
		if err := notifier.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if row := onlyOutboxRow(t, db); row.sent == "" {
			t.Errorf("%s: outbox row = %+v, want a delivery", provider, row)
		}
		if requests := server.requests(); len(requests) != 1 {
			t.Errorf("%s: %d requests, want one", provider, len(requests))
		}
		if !strings.Contains(text, "300 baseline changes confirmed") || !strings.HasSuffix(text, " more changes (see the console)") {
			t.Errorf("%s: the delivered message is %q", provider, text)
		}
	}
}

// Only a provider that refuses long messages has a limit, and the line that a
// late alert adds counts toward it.
func TestMessageLimitIncludesTheLateAlertLine(t *testing.T) {
	t.Parallel()
	for provider, rawURL := range providerExampleURLs {
		want := map[string]int{"discord": 5991, "ntfy": 4095, "telegram": 4086, "zulip": 10000}[provider]
		if got := messageLimit(rawURL); got != want {
			t.Errorf("%s: limit = %d, want %d", provider, got, want)
		}
	}
	event := manyChanges(50)
	full := engine.FormatEvent(event)
	prompt, late := event.CreatedAt.Add(time.Minute), event.CreatedAt.Add(3*time.Hour)
	if got := alertMessage(event, prompt, len(full)); got != full {
		t.Errorf("a prompt alert of exactly the limit changed: %q", got)
	}
	got := alertMessage(event, late, len(full))
	if len(got) > len(full) || !strings.Contains(got, " more changes (see the console)\nRaised at 2026-12-01 08:30 UTC") {
		t.Errorf("a late alert has %d bytes with a limit of %d: %q", len(got), len(full), got)
	}
	if !slices.Contains(strings.Split(alertMessage(manyChanges(300), late, 0), "\n"), "- [warning] host-000.example tcp/443: not-open -> open") {
		t.Error("an alert without a limit was shortened")
	}
}
