package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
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
	hosts := []string{"target.example", "outlook.office.com", "script.google.com", "script.googleusercontent.com", "accounts.google.com"}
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

// redirectTo answers with a redirect.
func redirectTo(status int, address string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", address)
		w.WriteHeader(status)
	}
}

// receivedRequests answers with first, and then with the other handlers in
// turn, and notes the method, address, and body of every request.
func receivedRequests(t *testing.T, server *providerServer, answers ...http.HandlerFunc) *[]string {
	t.Helper()
	received := &[]string{}
	server.set(false, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		answer := answers[min(len(*received), len(answers)-1)]
		*received = append(*received, r.Method+" "+r.Host+r.URL.Path+" "+string(body))
		answer(w, r)
	})
	return received
}

// A redirect that the client would follow without the message is a failure,
// whatever the page behind it answers, and that page is not requested. A
// redirect that keeps the message leads to a delivery.
func TestRedirectWithoutTheMessageIsAFailure(t *testing.T) {
	server := newProviderServer(t)
	accepted := answerWith(http.StatusOK, "<html>Sign in</html>")
	for path, send := range childSends(t) {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodGet} {
			for status, delivered := range map[int]bool{
				http.StatusMovedPermanently: false, http.StatusFound: false, http.StatusSeeOther: false,
				http.StatusTemporaryRedirect: true, http.StatusPermanentRedirect: true,
			} {
				name := fmt.Sprintf("%s, %s with status %d", path, method, status)
				received := receivedRequests(t, server, redirectTo(status, "/login"), accepted)
				err := send("generic://target.example/hook?method=" + method)
				if delivered {
					want := []string{method + " target.example/hook m", method + " target.example/login m"}
					if err != nil || !slices.Equal(*received, want) {
						t.Errorf("%s = %v after %q, want a delivery after %q", name, err, *received, want)
					}
					continue
				}
				if !errors.Is(err, errMessageNotRedirected) || failureClass(err) != store.DeliveryClassRedirect {
					t.Errorf("%s = %v, want a redirect failure", name, err)
				}
				if want := []string{method + " target.example/hook m"}; !slices.Equal(*received, want) {
					t.Errorf("%s: the server received %q, want %q", name, *received, want)
				}
			}
		}
		// The message can also get lost at a later redirect.
		receivedRequests(t, server, redirectTo(http.StatusTemporaryRedirect, "/moved"), redirectTo(http.StatusFound, "/login"), accepted)
		if err := send("generic://target.example/hook"); !errors.Is(err, errMessageNotRedirected) {
			t.Errorf("%s, a second redirect = %v, want a redirect failure", path, err)
		}
	}
}

// A redirect that drops the message fails for every provider, also for one
// that reads only the status.
func TestEveryHTTPProviderReportsARedirectWithoutTheMessage(t *testing.T) {
	server := newProviderServer(t)
	for path, send := range childSends(t) {
		for provider := range providerExampleURLs {
			switch provider {
			case "logger", "smtp": // no HTTP
				continue
			case "matrix": // starts with a request without a message
				continue
			}
			server.set(false, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/login" {
					answerWith(http.StatusOK, telegramSuccess)(w, r)
					return
				}
				redirectTo(http.StatusFound, "/login")(w, r)
			})
			if err := send(providerURL(server, path, provider)); err == nil || failureClass(err) != store.DeliveryClassRedirect {
				t.Errorf("%s: %s = %v, want a redirect failure", path, provider, err)
			}
			if got := server.requests(); slices.Contains(got, "/login") {
				t.Errorf("%s: %s requested %v without a message", path, provider, got)
			}
		}
	}
}

// Google runs an Apps Script web app before it redirects to the output of the
// script, so that one redirect does not mean that the message got lost. Any
// other redirect of a web app does.
func TestAppsScriptOutputIsADelivery(t *testing.T) {
	server := newProviderServer(t)
	const webApp, output = "script.google.com/macros/s/id/exec", "https://script.googleusercontent.com/macros/echo?user_content_key=key"
	success := answerWith(http.StatusOK, "ok")
	for path, send := range childSends(t) {
		for _, tc := range []struct {
			name, rawURL string
			answers      []http.HandlerFunc
			class        string
			requests     int
		}{
			{"output of the script", "generic://" + webApp, []http.HandlerFunc{redirectTo(http.StatusFound, output), success}, "", 2},
			{"output that is gone", "generic://" + webApp, []http.HandlerFunc{redirectTo(http.StatusFound, output), answerWith(http.StatusInternalServerError, "")}, store.DeliveryClassServerError, 2},
			{"sign-in page", "generic://" + webApp, []http.HandlerFunc{redirectTo(http.StatusFound, "https://accounts.google.com/ServiceLogin"), success}, store.DeliveryClassRedirect, 1},
			{"output without TLS", "generic://" + webApp, []http.HandlerFunc{redirectTo(http.StatusFound, strings.Replace(output, "https:", "http:", 1)), success}, store.DeliveryClassRedirect, 1},
			{"web app without TLS", "generic://" + webApp + "?disabletls=yes", []http.HandlerFunc{redirectTo(http.StatusFound, output), success}, store.DeliveryClassRedirect, 1},
			{"other host", "generic://target.example/exec", []http.HandlerFunc{redirectTo(http.StatusFound, output), success}, store.DeliveryClassRedirect, 1},
			// A script does not see the body of a GET.
			{"GET", "generic://" + webApp + "?method=GET", []http.HandlerFunc{redirectTo(http.StatusFound, output), success}, store.DeliveryClassRedirect, 1},
		} {
			received := receivedRequests(t, server, tc.answers...)
			err := send(tc.rawURL)
			class := ""
			if err != nil {
				class = failureClass(err)
			}
			if class != tc.class || len(*received) != tc.requests {
				t.Errorf("%s, %s = %v after %q, want class %q after %d requests", path, tc.name, err, *received, tc.class, tc.requests)
			}
		}
	}
}

// Matrix asks how to log in before it sends anything. That request has no
// message to lose, so a redirect of it is followed. A redirect of the login or
// the alert itself is a failure.
func TestMatrixLoginFollowsARedirectWithoutAMessage(t *testing.T) {
	server := newProviderServer(t)
	matrix := func(redirected string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			step := r.Method + " " + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			switch {
			case r.URL.Path == "/moved":
				answerWith(http.StatusOK, `{"flows":[{"type":"m.login.password"}]}`)(w, r)
			case step == redirected:
				redirectTo(http.StatusFound, "/moved")(w, r)
			case step == "GET login":
				answerWith(http.StatusOK, `{"flows":[{"type":"m.login.password"}]}`)(w, r)
			default:
				answerWith(http.StatusOK, `{"access_token":"token","home_server":"test","user_id":"@user:test","room_id":"!room:test","event_id":"$event"}`)(w, r)
			}
		}
	}
	for path, send := range childSends(t) {
		for step, class := range map[string]string{
			"": "", "GET login": "", "POST login": store.DeliveryClassRedirect, "POST m.room.message": store.DeliveryClassRedirect,
		} {
			server.set(false, matrix(step))
			err := send(providerURL(server, path, "matrix"))
			if got := server.requests(); step == "GET login" && !slices.Contains(got, "/moved") {
				t.Errorf("%s: the redirect of the login was not followed: %q", path, got)
			}
			if (err != nil) != (class != "") || err != nil && failureClass(err) != class {
				t.Errorf("%s, redirect of %q = %v after %q, want class %q", path, step, err, server.requests(), class)
			}
		}
	}
}

// useChildInProcess sends as the notification child does, in this process,
// and reports the outcome as the child's exit status does.
func useChildInProcess(t *testing.T) {
	t.Helper()
	originalIsTestBinary, originalRunner := notificationIsTestBinary, notificationProcessRunner
	notificationIsTestBinary = func() bool { return false }
	notificationProcessRunner = func(_ context.Context, rawURL, message string) error {
		if err := sendFromChild(rawURL, message); err != nil {
			return childFailure(notificationChildExitCode(err))
		}
		return nil
	}
	t.Cleanup(func() {
		notificationIsTestBinary, notificationProcessRunner = originalIsTestBinary, originalRunner
	})
}

// storedNotificationText returns everything that the database holds about
// deliveries, except the encrypted destination.
func storedNotificationText(t *testing.T, db *store.Store) string {
	t.Helper()
	var text strings.Builder
	for _, query := range []string{
		`SELECT COALESCE(group_concat(last_error||' '||CAST(payload_json AS TEXT)),'') FROM outbox`,
		`SELECT COALESCE(group_concat(last_error_code||' '||last_error_fingerprint),'') FROM notification_delivery_health`,
		`SELECT COALESCE(group_concat(CAST(payload_json AS TEXT)),'') FROM events`,
		`SELECT COALESCE(group_concat(detail),'') FROM security_audit`,
	} {
		var value string
		if err := db.DB.QueryRow(query).Scan(&value); err != nil {
			t.Fatal(err)
		}
		text.WriteString(value + "\n")
	}
	return text.String()
}

// The health of a destination and its test name the class of a failure, and
// neither they, the error that the daemon logs, nor the database hold
// anything of the provider's answer or the URL.
func TestDestinationShowsTheClassOfAFailure(t *testing.T) {
	server := newProviderServer(t)
	useChildInProcess(t)
	ctx := context.Background()
	const answer = "answer-of-the-provider"
	for _, rawURL := range []string{"generic://%s/private-path", "ntfy://%s/private-path"} {
		seen := map[string]string{}
		for _, tc := range []struct {
			name, host string
			status     int
			class      string
		}{
			{"wrong password", "target.example", http.StatusUnauthorized, store.DeliveryClassCredentials},
			{"bad request", "target.example", http.StatusBadRequest, store.DeliveryClassRejected},
			{"rate limit", "target.example", http.StatusTooManyRequests, store.DeliveryClassRateLimited},
			{"server error", "target.example", http.StatusServiceUnavailable, store.DeliveryClassServerError},
			{"unknown address", "target.example", http.StatusNotFound, store.DeliveryClassNotFound},
			{"refused connection", "target.example", 0, store.DeliveryClassConnect},
			{"untrusted certificate", "other.example", http.StatusOK, store.DeliveryClassTLS},
		} {
			name := rawURL + ", " + tc.name
			server.set(tc.status == 0, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"error":"`+answer+`"}`)
			})
			notifier, db, created := queuedManagedDelivery(t, fmt.Sprintf(rawURL, tc.host))
			drainErr := notifier.Drain(ctx)
			testErr := defaultNotifier(notifier).TestDestination(ctx, created.ID)
			var failure *store.DeliveryFailure
			if !errors.As(testErr, &failure) || !errors.Is(testErr, store.ErrDeliveryProvider) || failure.Class != tc.class {
				t.Errorf("%s: test = %v, want class %q", name, testErr, tc.class)
			}
			view, err := defaultNotifier(notifier).Destination(ctx, created.ID)
			if err != nil {
				t.Fatal(err)
			}
			if view.LastErrorClass != tc.class || view.LastErrorCode != "delivery_failed" || view.LastFailureAt == "" {
				t.Errorf("%s: destination = %+v, want class %q", name, view, tc.class)
			}
			if other, ok := seen[view.LastErrorClass]; ok {
				t.Errorf("%s has the same class as %s", name, other)
			}
			seen[view.LastErrorClass] = name
			shown := fmt.Sprintf("%v\n%v\n%+v\n%s", drainErr, testErr, view, storedNotificationText(t, db))
			for _, private := range []string{answer, "private-path", tc.host, fmt.Sprint(" ", tc.status, " "), http.StatusText(tc.status)} {
				if private != "" && strings.Contains(shown, private) {
					t.Errorf("%s: %q is in %s", name, private, shown)
				}
			}
		}
	}
}

// Every client that a provider uses names the class of an answer, and so does
// a policy's own failure.
func TestFailureClassNamesTheAnswer(t *testing.T) {
	server := newProviderServer(t)
	for path, send := range childSends(t) {
		for _, provider := range []string{"generic", "gotify", "matrix", "ntfy", "telegram"} {
			for status, want := range map[int]string{
				http.StatusUnauthorized: store.DeliveryClassCredentials, http.StatusForbidden: store.DeliveryClassCredentials,
				http.StatusNotFound: store.DeliveryClassNotFound, http.StatusGone: store.DeliveryClassNotFound,
				http.StatusBadRequest: store.DeliveryClassRejected, http.StatusRequestEntityTooLarge: store.DeliveryClassRejected,
				http.StatusTooManyRequests:     store.DeliveryClassRateLimited,
				http.StatusInternalServerError: store.DeliveryClassServerError, http.StatusBadGateway: store.DeliveryClassServerError,
				http.StatusNotModified: store.DeliveryClassRedirect,
			} {
				// The text of an answer does not decide the class.
				server.set(false, answerWith(status, `{"error":"x509: certificate, dial tcp"}`))
				if err := send(providerURL(server, path, provider)); err == nil || failureClass(err) != want {
					t.Errorf("%s: %s with status %d = %v, want class %q", path, provider, status, err, want)
				}
			}
		}
	}
	if got := statusClass(600); got != store.DeliveryClassProvider {
		t.Errorf("an unknown status has class %q", got)
	}
	if got := failureClass(fmt.Errorf("lookup: %w", destinationDNSFailure())); got != store.DeliveryClassDNS {
		t.Errorf("a name that the policy could not check has class %q", got)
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
