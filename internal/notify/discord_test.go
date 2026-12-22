package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const discordWebhook = "https://discord.com/api/webhooks/123456789012345678/token.part_value-1"

// discordText returns the text of a webhook message, and reports a message
// that Discord refuses.
func discordText(t *testing.T, r *http.Request) string {
	t.Helper()
	var payload struct {
		Embeds []struct {
			Title       string `json:"title"`
			Description string `json:"description"`
		} `json:"embeds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		t.Error(err)
		return ""
	}
	characters := func(text string) int { return len(utf16.Encode([]rune(text))) }
	total := 0
	var texts []string
	for index, embed := range payload.Embeds {
		if want := map[int]string{0: "EdgeWatch"}[index]; embed.Title != want {
			t.Errorf("embed %d has the title %q, want %q", index, embed.Title, want)
		}
		if count := characters(embed.Description); count > 4096 {
			t.Errorf("embed %d has %d characters", index, count)
		}
		total += characters(embed.Title) + characters(embed.Description)
		texts = append(texts, embed.Description)
	}
	if len(payload.Embeds) == 0 || len(payload.Embeds) > 10 || total > 6000 {
		t.Errorf("the message has %d embeds with %d characters", len(payload.Embeds), total)
	}
	return strings.Join(texts, "\n")
}

// A Discord message has every line of its alert, in one request, for each form
// of a destination URL and for both sends of the notification child.
func TestDiscordReceivesEveryLineOfAnAlert(t *testing.T) {
	console, err := CompileProviderConfig(ProviderConfig{Provider: "discord", Fields: map[string]string{"webhook_url": discordWebhook}})
	if err != nil {
		t.Fatal(err)
	}
	server := newProviderServer(t)
	policy := destinationTestPolicy(t)
	sends := map[string]func(string, string) error{
		"with a policy": func(rawURL, message string) error {
			return sendInProcessWithPolicy(context.Background(), rawURL, message, policy)
		},
		"without a policy": sendInProcess,
	}
	for path, send := range sends {
		for _, rawURL := range []string{console, "discord://token@id", "discord://token@id?splitLines=yes", "discord://token@id?splitlines=no", "discord://token@id/raw"} {
			for _, changes := range []int{1, 7, 8, 13, 50, 95, 300} {
				name := fmt.Sprintf("%s, %s, %d changes", path, rawURL, changes)
				var text string
				server.set(false, func(w http.ResponseWriter, r *http.Request) {
					text = discordText(t, r)
					w.WriteHeader(http.StatusNoContent)
				})
				event := manyChanges(changes)
				message := alertMessage(event, event.CreatedAt.Add(time.Minute), messageLimit(rawURL))
				if err := send(rawURL, message); err != nil {
					t.Errorf("%s: %v", name, err)
				}
				if requests := server.requests(); len(requests) != 1 {
					t.Errorf("%s: %d requests, want one", name, len(requests))
				}
				if text != message {
					t.Errorf("%s: Discord receives %q, want %q", name, text, message)
				}
				if listed := strings.Count(text, "\n- ["); listed != changes && changes < 300 {
					t.Errorf("%s: the message lists %d changes", name, listed)
				}
			}
		}
	}
}

// The appearance settings of a Discord URL still apply.
func TestDiscordKeepsTheAppearanceOfItsURL(t *testing.T) {
	server := newProviderServer(t)
	var payload struct {
		Username string `json:"username"`
		Avatar   string `json:"avatar_url"`
		Embeds   []struct {
			Color uint `json:"color"`
		} `json:"embeds"`
	}
	server.set(false, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	avatar := "https://target.example/a.png"
	if err := sendInProcess("discord://token@id?username=Scans&color=0x010203&avatar="+url.QueryEscape(avatar), "m"); err != nil {
		t.Fatal(err)
	}
	if payload.Username != "Scans" || payload.Avatar != avatar || len(payload.Embeds) != 1 || payload.Embeds[0].Color != 0x010203 {
		t.Fatalf("payload = %+v", payload)
	}
	if paths := server.requests(); len(paths) != 1 || paths[0] != "/api/webhooks/id/token" {
		t.Fatalf("requests = %v", paths)
	}
}

func TestDiscordEmbedsSplitAtLineEnds(t *testing.T) {
	t.Parallel()
	line := func(size int) string { return strings.Repeat("a", size) }
	for _, tc := range []struct {
		name, message string
		want          []string
	}{
		{"empty", "", []string{""}},
		{"exactly one embed", line(4096), []string{line(4096)}},
		{"a line that ends at the limit", line(4096) + "\nb", []string{line(4096), "b"}},
		{"a line that ends behind the limit", "b\n" + line(4095) + "\nc", []string{"b", line(4095), "c"}},
		{"a line longer than an embed", line(5000), []string{line(4096), line(904)}},
		{"a long line between short ones", "b\n" + line(5000) + "\nc", []string{"b", line(4096), line(904) + "\nc"}},
		{"characters of several bytes", "a" + strings.Repeat("🔴", 1100), []string{"a" + strings.Repeat("🔴", 1023), strings.Repeat("🔴", 77)}},
	} {
		var got []string
		for _, embed := range discordEmbeds(tc.message) {
			got = append(got, embed.Text)
			if !utf8.ValidString(embed.Text) {
				t.Errorf("%s: an embed splits a character", tc.name)
			}
		}
		if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", tc.want) {
			t.Errorf("%s: %d embeds %.80q, want %d embeds", tc.name, len(got), got, len(tc.want))
		}
	}
}
