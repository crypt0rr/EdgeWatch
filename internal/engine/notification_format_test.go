package engine

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/crypt0rr/edgewatch/internal/model"
)

func TestFormatEventPreservesTrustedNotificationText(t *testing.T) {
	event := model.Event{
		Type:    "changes-detected",
		Message: "1 baseline change confirmed",
		Job:     "edge_[prod]",
		ScanID:  "scan-1",
		Changes: []model.Change{{
			Severity: "critical",
			Kind:     "port",
			Target:   "2001:db8::1",
			Protocol: "tcp",
			Port:     443,
			Old:      "open|filtered",
			New:      "open",
		}},
	}

	got := FormatEvent(event)
	want := "🔴 EdgeWatch: 1 baseline change confirmed\n" +
		"Job: edge_[prod]\n" +
		"Scan: scan-1\n" +
		"- [critical] 2001:db8::1 tcp/443: open|filtered -> open"
	if got != want {
		t.Fatalf("FormatEvent() = %q, want %q", got, want)
	}
}

func TestFormatEventNormalizesQueuedLegacyChangeMessages(t *testing.T) {
	cases := []struct {
		typeName string
		message  string
		count    int
		want     string
	}{
		{typeName: "changes-detected", message: "1 baseline change(s) confirmed", want: "1 baseline change confirmed"},
		{typeName: "changes-recovered", message: "1 baseline change(s) recovered", want: "1 baseline change recovered"},
		{typeName: "changes-reminder", message: "Reminder: 1 baseline change(s) remain open", want: "Reminder: 1 baseline change remains open"},
		{typeName: "changes-detected", message: "3 baseline change(s) confirmed", count: 3, want: "3 baseline changes confirmed"},
	}
	for _, tc := range cases {
		t.Run(tc.typeName, func(t *testing.T) {
			event := model.Event{
				Type:         tc.typeName,
				Message:      tc.message,
				ChangesCount: tc.count,
				Changes:      []model.Change{{Severity: "warning", Kind: "port", Target: "192.0.2.1", Protocol: "tcp", Port: 443, Old: "not-open", New: "open"}},
			}
			if got := FormatEvent(event); !strings.Contains(got, "EdgeWatch: "+tc.want) {
				t.Fatalf("FormatEvent(legacy event) = %q, want summary %q", got, tc.want)
			}
		})
	}
}

func TestFormatEventSanitizesOnlyScanDerivedServiceText(t *testing.T) {
	event := model.Event{
		Type:    "changes-detected",
		Message: "1 baseline change confirmed",
		Job:     "edge_[prod]",
		Changes: []model.Change{{
			Severity: "warning",
			Kind:     "service",
			Target:   "192.0.2.1",
			Protocol: "tcp",
			Port:     443,
			Old:      "https | old",
			New:      "http | nginx*<@everyone>\u202Ehidden",
		}},
	}

	got := FormatEvent(event)
	for _, trusted := range []string{"1 baseline change confirmed", "Job: edge_[prod]", "https ｜ old -> http ｜ nginx＊‹＠everyone› hidden"} {
		if !strings.Contains(got, trusted) {
			t.Errorf("notification %q does not preserve/neutralize expected text %q", got, trusted)
		}
	}
	for _, unsafe := range []string{"<@everyone>", "\u202E", "http | nginx*"} {
		if strings.Contains(got, unsafe) {
			t.Errorf("notification retained unsafe scan-derived text %q: %q", unsafe, got)
		}
	}
}

func TestFormatEventPreservesTruncationAndCriticalIndicators(t *testing.T) {
	changes := make([]model.Change, 500)
	for i := range changes {
		target := fmt.Sprintf("192.0.2.%d", i%250)
		port := 1000 + i
		changes[i] = model.Change{
			Key:      fmt.Sprintf("port|%s|tcp|%d", target, port),
			Kind:     "port",
			Target:   target,
			Protocol: "tcp",
			Port:     port,
			New:      "open",
			Severity: "critical",
		}
	}
	cases := []struct {
		typeName string
		message  string
		prefix   string
	}{
		{typeName: "changes-detected", message: baselineChangeMessage(len(changes), "confirmed"), prefix: "🔴 EdgeWatch:"},
		{typeName: "changes-reminder", message: persistentIncidentReminderMessage(len(changes)), prefix: "🔴 EdgeWatch:"},
		{typeName: "changes-recovered", message: baselineChangeMessage(len(changes), "recovered"), prefix: "🟢 EdgeWatch:"},
	}
	for _, tc := range cases {
		t.Run(tc.typeName, func(t *testing.T) {
			event := model.Event{Type: tc.typeName, Job: "edge", ScanID: "scan-1", Message: tc.message, Changes: changes}
			bounded, payload, err := model.MarshalBoundedEvent(event, model.EventPayloadLimit)
			if err != nil {
				t.Fatalf("bound oversized event: %v", err)
			}
			if !bounded.ChangesTruncated || len(bounded.Changes) != 0 {
				t.Fatalf("event was not truncated: %#v", bounded)
			}
			var queued model.Event
			if err := json.Unmarshal(payload, &queued); err != nil {
				t.Fatalf("decode queued event: %v", err)
			}
			got := FormatEvent(queued)
			if !strings.HasPrefix(got, tc.prefix) {
				t.Errorf("FormatEvent() = %q, want prefix %q", got, tc.prefix)
			}
			if !strings.Contains(got, "(details truncated)") {
				t.Errorf("FormatEvent() = %q, want truncation notice", got)
			}
		})
	}
}

func TestBaselineChangeNotificationGrammar(t *testing.T) {
	cases := []struct {
		count     int
		detected  string
		recovered string
		reminder  string
	}{
		{count: 1, detected: "1 baseline change confirmed", recovered: "1 baseline change recovered", reminder: "Reminder: 1 baseline change remains open"},
		{count: 3, detected: "3 baseline changes confirmed", recovered: "3 baseline changes recovered", reminder: "Reminder: 3 baseline changes remain open"},
	}
	for _, tc := range cases {
		t.Run(tc.detected, func(t *testing.T) {
			if got := baselineChangeMessage(tc.count, "confirmed"); got != tc.detected {
				t.Errorf("detection message = %q, want %q", got, tc.detected)
			}
			if got := baselineChangeMessage(tc.count, "recovered"); got != tc.recovered {
				t.Errorf("recovery message = %q, want %q", got, tc.recovered)
			}
			if got := persistentIncidentReminderMessage(tc.count); got != tc.reminder {
				t.Errorf("reminder message = %q, want %q", got, tc.reminder)
			}
		})
	}
}

func TestScanOutcomeMessageSanitizesUntrustedErrorText(t *testing.T) {
	got := scanOutcomeMessage(model.Scan{Status: "failed", Error: "Nmap: probe <@everyone>\u202Ehidden"})
	want := "Scan failed: Nmap: probe ‹＠everyone› hidden"
	if got != want {
		t.Fatalf("scanOutcomeMessage() = %q, want %q", got, want)
	}
}

func portChanges(count int, criticalEvery int) []model.Change {
	changes := make([]model.Change, count)
	for index := range changes {
		changes[index] = model.Change{Kind: "port", Target: fmt.Sprintf("host-%03d.example", index), Protocol: "tcp", Port: 443, Old: "not-open", New: "open", Severity: "warning"}
		if criticalEvery > 0 && index%criticalEvery == criticalEvery-1 {
			changes[index].Severity = "critical"
		}
	}
	return changes
}

func TestFormatEventWithinShortensOnlyAMessageThatIsTooLong(t *testing.T) {
	t.Parallel()
	event := model.Event{Type: "changes-detected", Job: "edge", ScanID: "scan-1", Changes: portChanges(100, 25)}
	full := FormatEvent(event)
	if got := FormatEventWithin(event, len(full)); got != full {
		t.Fatalf("a message of exactly the limit changed:\n%s", got)
	}
	if got := FormatEventWithin(event, len(full)-1); len(got) >= len(full) || !strings.HasSuffix(got, "\nand 1 more change (see the console)") {
		t.Errorf("a message of one byte too many = %q", got)
	}
	for _, limit := range []int{len(full) - 200, 4086, 1000, 300} {
		got := FormatEventWithin(event, limit)
		if len(got) > limit || len(got) < limit-100 {
			t.Errorf("limit %d: the message has %d bytes", limit, len(got))
		}
		if !strings.HasPrefix(got, "🔴 EdgeWatch: 100 baseline changes confirmed\nJob: edge\nScan: scan-1\n- [critical] host-024.example") {
			t.Errorf("limit %d: the message does not start with its headline and a critical change:\n%s", limit, got)
		}
		lines := strings.Split(got, "\n")
		listed := strings.Count(got, "\n- [")
		if want := fmt.Sprintf("and %d more changes (see the console)", 100-listed); lines[len(lines)-1] != want {
			t.Errorf("limit %d: the last line is %q, want %q", limit, lines[len(lines)-1], want)
		}
		if last := strings.LastIndex(got, "[critical]"); strings.Contains(got[:last], "[warning]") {
			t.Errorf("limit %d: a critical change follows another one:\n%s", limit, got)
		}
	}
	if len(event.Changes) != 100 || event.Changes[0].Severity != "warning" {
		t.Fatal("shortening the message changed the event")
	}
}

func TestFormatEventWithinCountsEveryOmittedChange(t *testing.T) {
	t.Parallel()
	// The last change is too long to list, and the shorter one after it fits.
	changes := portChanges(3, 0)
	changes[1].Target = strings.Repeat("a", 400)
	event := model.Event{Type: "changes-detected", Job: "edge", Changes: changes}
	want := "EdgeWatch: 3 baseline changes confirmed\nJob: edge\n- [warning] host-000.example tcp/443: not-open -> open\n- [warning] host-002.example tcp/443: not-open -> open\nand 1 more change (see the console)"
	if got := FormatEventWithin(event, 300); got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
	// An event above the payload limit is stored without its changes, and its
	// headline keeps the total and the critical marker.
	stored, _, err := model.MarshalBoundedEvent(model.Event{Type: "changes-detected", Job: "edge", Changes: portChanges(1000, 1000)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := FormatEventWithin(stored, 4086), "🔴 EdgeWatch: 1000 baseline changes confirmed (details truncated)\nJob: edge"; got != want {
		t.Errorf("message = %q, want %q", got, want)
	}
}

func TestFormatEventWithinNeverSplitsACharacter(t *testing.T) {
	t.Parallel()
	for _, event := range []model.Event{
		{Type: "scan-anomaly", Job: strings.Repeat("é", 300), Message: strings.Repeat("€", 300)},
		{Type: "changes-detected", Job: strings.Repeat("🔒", 300), Changes: portChanges(3, 0)},
	} {
		full := FormatEvent(event)
		for limit := range len(full) {
			got := FormatEventWithin(event, limit)
			if !utf8.ValidString(got) {
				t.Fatalf("limit %d: the message %q is not valid UTF-8", limit, got)
			}
			if limit >= 100 && (len(got) > limit || len(got) < limit-120) {
				t.Fatalf("limit %d: the message has %d bytes", limit, len(got))
			}
		}
	}
}
