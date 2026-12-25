package notify

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containrrr/shoutrrr/pkg/router"
	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

// providerExampleURLs holds one valid URL for every provider of the pinned
// Shoutrrr version.
var providerExampleURLs = map[string]string{
	"bark":       "bark://:device-key@target.example",
	"discord":    "discord://token@id",
	"generic":    "generic+https://target.example/hook?template=json",
	"googlechat": "googlechat://target.example/v1/spaces/FOO/messages?key=bar&token=baz",
	"gotify":     "gotify://target.example/Aaa.bbb.ccc.ddd",
	"hangouts":   "hangouts://target.example/v1/spaces/FOO/messages?key=bar&token=baz",
	"ifttt":      "ifttt://key?events=event",
	"join":       "join://:apikey@join/?devices=device",
	"logger":     "logger://",
	"matrix":     "matrix://user:pass@target.example:443?rooms=room1",
	"mattermost": "mattermost://user@target.example/token",
	"ntfy":       "ntfy://user:pass@target.example/topic",
	"opsgenie":   "opsgenie://target.example/token?responders=user:dummy",
	"pushbullet": "pushbullet://tokentokentokentokentokentokentoke",
	"pushover":   "pushover://:token@user/?devices=device",
	"rocketchat": "rocketchat://target.example/token/channel",
	"slack":      "slack://AAAAAAAAA/BBBBBBBBB/123456789123456789123456",
	"smtp":       "smtp://target.example:25/?fromAddress=from%40host.tld&toAddresses=to%40host.tld",
	"teams":      "teams://11111111-4444-4444-8444-cccccccccccc@22222222-4444-4444-8444-cccccccccccc/33333333012222222222333333333344/44444444-4444-4444-8444-cccccccccccc",
	"telegram":   "telegram://000000000:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@telegram?channels=channel",
	"zulip":      "zulip://mail:key@target.example/?stream=foo&topic=bar",
}

// recordNetworkUse replaces the process-wide HTTP transports and the resolver
// with ones that only count and fail, and returns the count.
func recordNetworkUse(t *testing.T) *atomic.Int32 {
	t.Helper()
	var used atomic.Int32
	refuse := func(context.Context, string, string) (net.Conn, error) {
		used.Add(1)
		return nil, errors.New("the test allows no network use")
	}
	oldTransport, oldClientTransport, oldResolver := http.DefaultTransport, http.DefaultClient.Transport, net.DefaultResolver
	http.DefaultTransport = &http.Transport{DialContext: refuse}
	http.DefaultClient.Transport = nil
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: refuse}
	t.Cleanup(func() {
		http.DefaultTransport, http.DefaultClient.Transport, net.DefaultResolver = oldTransport, oldClientTransport, oldResolver
	})
	return &used
}

// The daemon checks URLs without contacting anyone. A provider that a later
// Shoutrrr version adds, or that starts to use the network while it
// initializes, fails here.
func TestURLCheckUsesNoNetworkForAnyProvider(t *testing.T) {
	services := (&router.ServiceRouter{}).ListServices()
	sort.Strings(services)
	if len(services) != len(providerExampleURLs) {
		t.Fatalf("there are %d example URLs for the %d providers %v", len(providerExampleURLs), len(services), services)
	}
	used := recordNetworkUse(t)
	for _, provider := range services {
		raw, ok := providerExampleURLs[provider]
		if !ok {
			t.Errorf("provider %q has no example URL", provider)
			continue
		}
		got, err := validateManagedURL(raw)
		if err != nil {
			t.Errorf("%s: a valid URL was refused: %v", provider, err)
		}
		if want, _, _ := strings.Cut(raw, ":"); got != want {
			t.Errorf("%s: provider = %q, want %q", provider, got, want)
		}
		if count := used.Swap(0); count != 0 {
			t.Errorf("%s: checking the URL used the network %d times", provider, count)
		}
	}
	for _, raw := range []string{
		"MATRIX://user:pass@target.example/?rooms=room1",
		"matrix://user@target.example",
		"matrix://:access-token@target.example/?disableTLS=yes",
	} {
		if _, err := validateManagedURL(raw); err != nil {
			t.Errorf("%s was refused: %v", raw, err)
		}
	}
	// The rest of a Matrix URL is still checked, and a URL that makes a
	// provider's parser panic is invalid.
	for _, raw := range []string{
		"matrix://user:pass@target.example/?unknown=1",
		"matrix+https://user:pass@target.example/",
		"matrix://user:pass@target.example/?rooms=",
		"teams://group@tenant/alt",
	} {
		if _, err := validateManagedURL(raw); err == nil || err.Error() != "notification URL is not a valid Shoutrrr destination" {
			t.Errorf("%s = %v, want the fixed error for an invalid URL", raw, err)
		}
	}
	if count := used.Load(); count != 0 {
		t.Errorf("checking Matrix URLs used the network %d times", count)
	}
}

// homeserver is a Matrix server for tests. It counts requests, and a login
// can be redirected or left unanswered.
type homeserver struct {
	*httptest.Server
	mu       sync.Mutex
	paths    []string
	redirect string
	hang     chan struct{}
}

func newHomeserver(t *testing.T) *homeserver {
	t.Helper()
	server := &homeserver{}
	server.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/_matrix/") {
			// Tools on a developer's machine may probe new local ports.
			http.NotFound(w, r)
			return
		}
		server.mu.Lock()
		server.paths = append(server.paths, r.Method+" "+r.URL.Path)
		redirect, hang := server.redirect, server.hang
		server.mu.Unlock()
		switch {
		case hang != nil:
			select {
			case <-hang:
			case <-r.Context().Done():
			}
		case redirect != "":
			http.Redirect(w, r, redirect, http.StatusFound)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/login"):
			_, _ = w.Write([]byte(`{"flows":[{"type":"m.login.password"}]}`))
		case strings.HasSuffix(r.URL.Path, "/login"):
			_, _ = w.Write([]byte(`{"access_token":"token","home_server":"test","user_id":"@user:test"}`))
		case strings.Contains(r.URL.Path, "/join/"):
			_, _ = w.Write([]byte(`{"room_id":"!room:test"}`))
		default:
			_, _ = w.Write([]byte(`{"event_id":"$event"}`))
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func (s *homeserver) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...)
}

func (s *homeserver) url(t *testing.T, host string) string {
	t.Helper()
	parsed, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return "matrix://user:pass@" + net.JoinHostPort(host, parsed.Port()) + "/?disableTLS=yes&rooms=!room:test"
}

// No daemon path that saves, loads, lists, or checks destinations contacts
// the server of a Matrix destination. Only a send does.
func TestDaemonNeverContactsAMatrixServer(t *testing.T) {
	ctx := context.Background()
	server := newHomeserver(t)
	raw := server.url(t, "127.0.0.1")
	notifier, db, _, otherStore := twoTenantNotifier(t)

	created, err := defaultNotifier(notifier).createManaged(ctx, "Matrix", raw, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := defaultNotifier(notifier).updateManaged(ctx, created.ID, created.Revision, "Matrix", &raw, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := notifier.Tenant(otherStore).createManaged(ctx, "Other", "generic://192.0.2.1/hook", true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := notifier.Platform(db.Platform()).CreateManagedWithAudit(ctx, "Platform", raw, true, addPlatformAdmin(t, db)); err != nil {
		t.Fatal(err)
	}
	if err := notifier.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if views := defaultDestinations(t, notifier); len(views) != 1 || views[0].Locked {
		t.Fatalf("destinations = %+v, want one that is not locked", views)
	}
	if status := defaultStatus(t, notifier); status.Locked != 0 {
		t.Fatalf("status = %+v, want no locked destination", status)
	}
	if err := notifier.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, locked, err := CheckKey(ctx, db, notifier.keyPath); err != nil || locked != 0 {
		t.Fatalf("key check: locked=%d err=%v", locked, err)
	}
	if err := ValidateConfiguredURLs([]string{raw}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewWithKeyFileContext(ctx, db, []string{raw}, notifier.keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportConfiguredURLs(ctx, db, []string{raw}, notifier.keyPath); err != nil {
		t.Fatal(err)
	}
	if got := server.requests(); len(got) != 0 {
		t.Fatalf("the daemon contacted the server: %v", got)
	}

	if err := sendInProcess(raw, "message"); err != nil {
		t.Fatalf("the send failed: %v", err)
	}
	if got := server.requests(); len(got) < 4 {
		t.Fatalf("the send made the requests %v, want a login, a join, and a message", got)
	}
}

// A refused address is refused before anything is sent to it, on save and in
// the notification child.
func TestRefusedMatrixDestinationReceivesNothing(t *testing.T) {
	ctx := context.Background()
	server := newHomeserver(t)
	notifier, _, _, _ := twoTenantNotifier(t)
	if err := notifier.SetTargetExclusions(config.DefaultTargetExclusions()); err != nil {
		t.Fatal(err)
	}
	raw := server.url(t, "127.0.0.1")
	if _, err := defaultNotifier(notifier).createManaged(ctx, "Matrix", raw, true, nil); !errors.Is(err, ErrDestinationExcluded) {
		t.Fatalf("create = %v, want the destination refused", err)
	}
	if err := sendInProcessWithPolicy(ctx, raw, "message", destinationTestPolicy(t)); !errors.Is(err, ErrDestinationExcluded) {
		t.Fatalf("send = %v, want the destination refused", err)
	}
	if got := server.requests(); len(got) != 0 {
		t.Fatalf("the refused server received %v", got)
	}
}

// The guards are in place while a provider initializes: a login that is
// redirected to a refused address stops there.
func TestGuardsCoverProviderInitialization(t *testing.T) {
	globals := captureDestinationGuardProcessGlobals(t)
	refused := newHomeserver(t)
	server := newHomeserver(t)
	server.redirect = refused.URL + "/_matrix/internal"
	address := server.Listener.Addr().String()
	useDestinationSendHooks(t,
		func(_ context.Context, host string) ([]netip.Addr, error) {
			if host != "matrix.example" {
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		},
		func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialDestinationTestAddress(ctx, network, address)
		})
	err := sendInProcessWithPolicy(context.Background(), server.url(t, "matrix.example"), "message", destinationTestPolicy(t))
	if !errors.Is(err, ErrDestinationExcluded) {
		t.Fatalf("send = %v, want the redirect refused", err)
	}
	if got := server.requests(); len(got) != 1 {
		t.Fatalf("the server received %v, want the one redirected login", got)
	}
	if got := refused.requests(); len(got) != 0 {
		t.Fatalf("the refused server received %v", got)
	}
	globals.assertRestored(t)

	server.mu.Lock()
	server.redirect = ""
	server.mu.Unlock()
	if err := sendInProcessWithPolicy(context.Background(), server.url(t, "matrix.example"), "message", destinationTestPolicy(t)); err != nil {
		t.Fatalf("an allowed Matrix destination failed: %v", err)
	}
}

// A server that accepts the connection and never answers a login ends the
// notification child in its provider timeout, with and without a destination
// policy. The timed-out login keeps running until the process exits, so each
// case runs in a process of its own, as the child does.
func TestProviderTimeoutCoversInitialization(t *testing.T) {
	const modeEnv = "EDGEWATCH_NOTIFY_LOGIN_TIMEOUT_TEST_MODE"
	mode := os.Getenv(modeEnv)
	if mode == "" {
		for _, childMode := range []string{"without a policy", "with a policy"} {
			cmd := exec.Command(os.Args[0], "-test.run=^TestProviderTimeoutCoversInitialization$")
			cmd.Env = append(environmentWithout(modeEnv), modeEnv+"="+childMode)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", childMode, err, output)
			}
		}
		return
	}
	notificationProviderTimeout = 200 * time.Millisecond
	server := newHomeserver(t)
	server.hang = make(chan struct{})
	defer close(server.hang)
	request := notificationProcessRequest{URL: server.url(t, "127.0.0.1"), Message: "message"}
	if mode == "with a policy" {
		request.URL = server.url(t, "matrix.example")
		request.TargetExclusions = []string{"198.51.100.0/24"}
		address := server.Listener.Addr().String()
		destinationLookup = func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		}
		destinationTargetDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialDestinationTestAddress(ctx, network, address)
		}
		destinationProxyLookup = func(*http.Request) (*url.URL, error) { return nil, nil }
	}
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- RunSendChild(strings.NewReader(string(payload))) }()
	select {
	case err = <-result:
	case <-time.After(10 * time.Second):
		t.Fatal("the notification child did not return after its provider timeout")
	}
	var childErr *ChildExitError
	if !errors.As(err, &childErr) || childErr.ExitCode() != childExitTimeout {
		t.Fatalf("child send = %v, want the provider timeout", err)
	}
	if got := server.requests(); len(got) != 1 {
		t.Fatalf("the server received %v, want the one unanswered login", got)
	}
}

// The policy refuses a URL that names no host, for every provider that
// connects to the host of its URL.
func TestDestinationWithoutAHostIsRefused(t *testing.T) {
	ctx := context.Background()
	useFakeDNS(t, map[string]string{"outlook.office.com": "203.0.113.10"})
	policy := destinationTestPolicy(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var accepts atomic.Int32
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			_ = connection.Close()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(name, raw string) {
		t.Helper()
		if err := checkDestinationForSave(ctx, policy, raw); !errors.Is(err, ErrDestinationExcluded) {
			t.Errorf("%s: save check = %v, want the destination refused", name, err)
		}
		if err := sendInProcessWithPolicy(ctx, raw, "message", policy); !errors.Is(err, ErrDestinationExcluded) {
			t.Errorf("%s: child send = %v, want the destination refused", name, err)
		}
	}
	for provider, raw := range providerExampleURLs {
		if fixedHostProviders[provider] || provider == "teams" {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		for name, host := range map[string]string{"empty host": "", "only a port": ":" + port} {
			parsed.Host = host
			refuse(provider+" with "+name, parsed.String())
		}
	}
	teams := providerExampleURLs["teams"]
	refuse("teams with only a port", teams+"?host=:"+port)
	refuse("teams with only a port and a path", teams+"?host=:"+port+"/hook")
	refuse("custom teams with an empty host", "teams+https:///webhookb2/hook")
	if err := policy.check(ctx, teams+"?host="); err != nil {
		t.Errorf("teams with an empty host parameter = %v, want its default host accepted", err)
	}
	if err := policy.check(ctx, "logger://"); err != nil {
		t.Errorf("logger = %v, want it accepted because it connects to nothing", err)
	}
	if err := (*destinationPolicy)(nil).check(ctx, "smtp://:25/"); err != nil {
		t.Errorf("without a policy = %v, want the URL accepted", err)
	}
	if count := accepts.Load(); count != 0 {
		t.Errorf("the local listener accepted %d connections", count)
	}
}

// An unusable URL that is already stored locks its destination and does not
// stop the others.
func TestStoredInvalidURLStillLocksItsDestination(t *testing.T) {
	ctx := context.Background()
	db := storetest.OpenFresh(t)
	t.Cleanup(func() { _ = db.Close() })
	notifier, err := New(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	created, err := defaultNotifier(notifier).createManaged(ctx, "Webhook", "generic://192.0.2.1/hook", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := loadKey(notifier.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := sealURL(key, created.ID, "matrix://user:pass@192.0.2.1/?rooms=")
	if err != nil {
		t.Fatal(err)
	}
	managed, keyErr := notifier.openManaged([]store.ManagedNotification{{ID: created.ID, Nonce: nonce, Ciphertext: ciphertext}})
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	if entry := managed[created.ID]; !entry.locked || entry.code != "invalid_destination" {
		t.Fatalf("destination = locked %t, code %q, want invalid_destination", entry.locked, entry.code)
	}
}
