package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/store"
)

// providerServer stands in for every provider: the tests connect each
// provider host to it, over TLS or not, so no test contacts a provider.
type providerServer struct {
	plain, tls string
	closed     string

	mu     sync.Mutex
	refuse bool
	answer http.HandlerFunc
	paths  []string
}

func (s *providerServer) set(refuse bool, answer http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse, s.answer, s.paths = refuse, answer, nil
}

func (s *providerServer) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.paths)
}

func (s *providerServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.paths = append(s.paths, r.URL.Path)
	answer := s.answer
	s.mu.Unlock()
	answer(w, r)
}

func (s *providerServer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	s.mu.Lock()
	refuse := s.refuse
	s.mu.Unlock()
	switch {
	case refuse:
		address = s.closed
	case strings.HasSuffix(address, ":80"):
		address = s.plain
	default:
		address = s.tls
	}
	return dialDestinationTestAddress(ctx, network, address)
}

func newProviderServer(t *testing.T) *providerServer {
	t.Helper()
	hosts := []string{"target.example", "outlook.office.com"}
	for _, fixed := range fixedHostDestinations {
		hosts = append(hosts, fixed...)
	}
	certificate, roots := testDestinationCertificate(t, hosts...)
	server := &providerServer{closed: closedAddress(t)}
	plain := httptest.NewServer(server)
	secure := httptest.NewUnstartedServer(server)
	secure.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	secure.StartTLS()
	t.Cleanup(func() {
		// Some providers leave the connection of an answer open.
		plain.CloseClientConnections()
		secure.CloseClientConnections()
		plain.Close()
		secure.Close()
	})
	server.plain, server.tls = plain.Listener.Addr().String(), secure.Listener.Addr().String()

	oldTransport, oldClientTransport, oldRedirect := http.DefaultTransport, http.DefaultClient.Transport, http.DefaultClient.CheckRedirect
	http.DefaultTransport = &http.Transport{DialContext: server.dial, TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}
	http.DefaultClient.Transport = nil
	t.Cleanup(func() {
		http.DefaultTransport, http.DefaultClient.Transport, http.DefaultClient.CheckRedirect = oldTransport, oldClientTransport, oldRedirect
	})
	useDestinationSendHooks(t, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}, server.dial)
	return server
}

func closedAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

func answerWith(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// sendFromChild sends as the notification child does without a policy. The
// child leaves the recorder on the default client until it exits, so a test
// removes it.
func sendFromChild(rawURL, message string) error {
	transport := http.DefaultClient.Transport
	defer func() { http.DefaultClient.Transport = transport }()
	return sendInProcessForChild(rawURL, message)
}

// childSends are the two sends of the notification child.
func childSends(t *testing.T) map[string]func(rawURL string) error {
	t.Helper()
	policy := destinationTestPolicy(t)
	return map[string]func(string) error{
		"with a policy":    func(rawURL string) error { return sendInProcessWithPolicy(context.Background(), rawURL, "m", policy) },
		"without a policy": func(rawURL string) error { return sendFromChild(rawURL, "m") },
	}
}

const (
	telegramOneChat  = "telegram://000000000:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@telegram?channels=one"
	telegramTwoChats = telegramOneChat + ",two"
	telegramSuccess  = `{"ok":true,"result":{}}`
)

// No provider may report a delivery when its request failed. A provider of a
// later Shoutrrr version that hides a failure fails here.
func TestEveryHTTPProviderReportsAFailedRequest(t *testing.T) {
	server := newProviderServer(t)
	for path, send := range childSends(t) {
		for _, failure := range []struct {
			name   string
			refuse bool
			answer http.HandlerFunc
		}{
			{"refused connection", true, nil},
			{"502 with HTML", false, answerWith(http.StatusBadGateway, "<html></html>")},
			{"401 without a body", false, answerWith(http.StatusUnauthorized, "")},
		} {
			server.set(failure.refuse, failure.answer)
			for provider, rawURL := range providerExampleURLs {
				switch provider {
				case "logger", "smtp": // no HTTP; see TestRefusedSMTPConnectionIsReported
					continue
				case "gotify":
					// Gotify has its own client, which only the policy guards reach.
					host := "target.example"
					if path == "without a policy" {
						host = server.plain
						if failure.refuse {
							host = server.closed
						}
					}
					rawURL = "gotify://" + host + "/Aaa.bbb.ccc.ddd?disabletls=yes"
				}
				err := send(rawURL)
				if err == nil {
					t.Errorf("%s, %s: %s reported a delivery", path, failure.name, provider)
				} else if class := failureClass(err); failure.refuse && class != store.DeliveryClassConnect {
					t.Errorf("%s, %s: %s has failure class %q", path, failure.name, provider, class)
				}
			}
			if !failure.refuse && len(server.requests()) < len(providerExampleURLs)-2 {
				t.Errorf("%s, %s: the server received only %v", path, failure.name, server.requests())
			}
		}
	}
}

func TestSendRecorderFollowsEveryRequestOfASend(t *testing.T) {
	server := newProviderServer(t)
	var count int
	inTurn := func(answers ...http.HandlerFunc) http.HandlerFunc {
		count = 0
		return func(w http.ResponseWriter, r *http.Request) {
			answer := answers[min(count, len(answers)-1)]
			count++
			answer(w, r)
		}
	}
	redirect := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://api.telegram.org/moved")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}
	success, failed := answerWith(http.StatusOK, telegramSuccess), answerWith(http.StatusBadGateway, "<html></html>")
	for path, send := range childSends(t) {
		for _, tc := range []struct {
			name     string
			rawURL   string
			answers  []http.HandlerFunc
			requests int
			failed   bool
		}{
			{"every chat succeeds", telegramTwoChats, []http.HandlerFunc{success}, 2, false},
			{"only the first chat fails", telegramTwoChats, []http.HandlerFunc{failed, success}, 2, true},
			{"only the last chat fails", telegramTwoChats, []http.HandlerFunc{success, failed}, 2, true},
			{"a followed redirect succeeds", telegramOneChat, []http.HandlerFunc{redirect, success}, 2, false},
			{"a followed redirect fails", telegramOneChat, []http.HandlerFunc{redirect, failed}, 2, true},
			{"a redirect without a target", telegramOneChat, []http.HandlerFunc{answerWith(http.StatusFound, "")}, 1, true},
			{"endless redirects", telegramOneChat, []http.HandlerFunc{redirect}, 10, true},
		} {
			server.set(false, inTurn(tc.answers...))
			if err := send(tc.rawURL); (err != nil) != tc.failed || len(server.requests()) != tc.requests {
				t.Errorf("%s, %s = %v after %d requests, want failed = %t after %d", path, tc.name, err, len(server.requests()), tc.failed, tc.requests)
			}
		}
	}
}

// A redirect that the destination policy refuses is an excluded destination,
// also for a provider that does not report the failure itself.
func TestRefusedRedirectOfASilentProviderIsExcluded(t *testing.T) {
	server := newProviderServer(t)
	server.set(false, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://198.51.100.10/moved")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	err := sendInProcessWithPolicy(context.Background(), telegramOneChat, "m", destinationTestPolicy(t, "198.51.100.0/24"))
	if !errors.Is(err, ErrDestinationExcluded) {
		t.Fatalf("a refused redirect = %v, want an excluded destination", err)
	}
	if got := server.requests(); len(got) != 1 {
		t.Fatalf("the server received %v, want only the first request", got)
	}
}

func TestRefusedSMTPConnectionIsReported(t *testing.T) {
	err := sendFromChild("smtp://"+closedAddress(t)+"/?fromAddress=from%40host.tld&toAddresses=to%40host.tld", "m")
	if err == nil || failureClass(err) != store.DeliveryClassConnect {
		t.Fatalf("a refused SMTP connection = %v, want a failed connection", err)
	}
}

// TestNotificationChildProcess is the notification child of the tests that
// need a real one: useRealChild starts the test binary with it.
func TestNotificationChildProcess(t *testing.T) {
	if !slices.Contains(os.Args, "notify-send") {
		t.Skip("runs only as the notification child of another test")
	}
	err := RunSendChild(os.Stdin)
	var childErr *ChildExitError
	switch {
	case errors.As(err, &childErr):
		os.Exit(childErr.ExitCode())
	case err != nil:
		os.Exit(1)
	}
	os.Exit(0)
}

func useRealChild(t *testing.T) {
	t.Helper()
	originalIsTestBinary, originalCommand := notificationIsTestBinary, notificationCommandContext
	notificationIsTestBinary = func() bool { return false }
	notificationCommandContext = func(ctx context.Context, executable string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, executable, append([]string{"-test.run=^TestNotificationChildProcess$"}, args...)...)
	}
	t.Cleanup(func() {
		notificationIsTestBinary, notificationCommandContext = originalIsTestBinary, originalCommand
	})
}

// useProviderProxy makes the notification child reach every provider through
// a local proxy that connects it to server, and trust the server.
func useProviderProxy(t *testing.T, server *providerServer) {
	t.Helper()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		upstream, err := server.dial(r.Context(), "tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		client, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(upstream, client) }()
		_, _ = io.Copy(client, upstream)
	}))
	t.Cleanup(proxy.Close)
	secure, err := tls.Dial("tcp", server.tls, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // reads the certificate of the test server
	if err != nil {
		t.Fatal(err)
	}
	defer secure.Close()
	var bundle bytes.Buffer
	if err := pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: secure.ConnectionState().PeerCertificates[0].Raw}); err != nil {
		t.Fatal(err)
	}
	authorities := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(authorities, bundle.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range notificationChildEnvironmentAllowlist {
		if strings.HasSuffix(strings.ToLower(name), "_proxy") {
			t.Setenv(name, "")
		}
	}
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("SSL_CERT_FILE", authorities)
}

// An alert whose Telegram request failed stays in the outbox and arrives on a
// later pass, and a destination test reports the failure.
func TestFailedTelegramRequestIsSentAgain(t *testing.T) {
	server := newProviderServer(t)
	notifier, db, created := queuedManagedDelivery(t, telegramOneChat)
	useProviderProxy(t, server)
	useRealChild(t)
	ctx := context.Background()

	proxy := os.Getenv("HTTPS_PROXY")
	server.set(false, answerWith(http.StatusBadGateway, "<html></html>"))
	for attempt, failure := range []struct{ name, proxy string }{
		{"refused connection", "http://" + closedAddress(t)},
		{"502 with HTML", proxy},
	} {
		t.Setenv("HTTPS_PROXY", failure.proxy)
		if err := notifier.Drain(ctx); err == nil {
			t.Fatalf("%s: the failed request was not reported", failure.name)
		}
		row := onlyOutboxRow(t, db)
		if row.attempts != attempt+1 || row.sent != "" || row.terminal != "" || !row.nextAt.After(time.Now()) {
			t.Fatalf("%s: outbox row = %+v, want %d attempts and a later retry", failure.name, row, attempt+1)
		}
		if err := defaultNotifier(notifier).TestDestination(ctx, created.ID); err == nil {
			t.Fatalf("%s: the destination test reported a delivery", failure.name)
		}
		if _, err := db.DB.ExecContext(ctx, `UPDATE outbox SET next_at=?`, time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}

	server.set(false, answerWith(http.StatusOK, telegramSuccess))
	if err := notifier.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if row := onlyOutboxRow(t, db); row.sent == "" {
		t.Fatalf("outbox row after the provider recovered = %+v, want a delivery", row)
	}
	if got := server.requests(); len(got) != 1 || !strings.HasSuffix(got[0], "/sendMessage") {
		t.Fatalf("the server received %v, want the one message", got)
	}
}
