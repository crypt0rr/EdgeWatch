package notify

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// endlessLimit ends an answer that is read without a limit, so that a test
// that fails uses a limited amount of memory.
const endlessLimit = 64 << 20

// endlessAnswer sends a header and the start of a body, and then keeps
// sending body until the client closes the connection. It counts what it sent.
func endlessAnswer(sent *atomic.Int64, start string) http.HandlerFunc {
	chunk := []byte(strings.Repeat("a", 64<<10))
	return func(w http.ResponseWriter, _ *http.Request) {
		sent.Store(0)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, start)
		for sent.Load() < endlessLimit {
			n, err := w.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}
}

// providerURL is the example URL of a provider. Gotify has its own client,
// which reaches the test server only with a policy or by its address.
func providerURL(server *providerServer, path, provider string) string {
	if provider == "gotify" {
		host := "target.example"
		if path == "without a policy" {
			host = server.plain
		}
		return "gotify://" + host + "/Aaa.bbb.ccc.ddd?disabletls=yes"
	}
	return providerExampleURLs[provider]
}

// Every HTTP provider stops reading an answer that does not end. The alert is
// then delivered for a provider that uses the status, and not for one that
// needs the answer, or that never answers with status 200, as Discord.
func TestEveryHTTPProviderReadsALimitedAnswer(t *testing.T) {
	server := newProviderServer(t)
	var sent atomic.Int64
	server.set(false, endlessAnswer(&sent, `{"text":"`))
	failures := []string{"bark", "discord", "gotify", "matrix", "ntfy", "pushbullet", "slack"}
	for path, send := range childSends(t) {
		for provider := range providerExampleURLs {
			if provider == "logger" || provider == "smtp" { // no HTTP
				continue
			}
			err := send(providerURL(server, path, provider))
			if failed := err != nil; failed != slices.Contains(failures, provider) {
				t.Errorf("%s: %s with an endless answer = %v", path, provider, err)
			}
			if got := sent.Load(); got >= endlessLimit {
				t.Errorf("%s: %s read an endless answer of %d bytes", path, provider, got)
			}
		}
	}
}

// The header of an answer has a limit as well, whatever client reads it.
func TestEveryHTTPProviderReadsALimitedAnswerHeader(t *testing.T) {
	server := newProviderServer(t)
	line := strings.Repeat("X-Padding: aaaaaaaaaaaaaaaa\r\n", 1024)
	var sent atomic.Int64
	server.set(false, func(w http.ResponseWriter, _ *http.Request) {
		connection, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer connection.Close()
		sent.Store(0)
		_, _ = io.WriteString(connection, "HTTP/1.1 200 OK\r\n")
		for sent.Load() < endlessLimit {
			n, err := io.WriteString(connection, line)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	for path, send := range childSends(t) {
		for _, provider := range []string{"generic", "gotify", "matrix"} {
			err := send(providerURL(server, path, provider))
			if err == nil {
				t.Errorf("%s: %s reported a delivery without an answer", path, provider)
			} else if !strings.Contains(err.Error(), "server response headers exceeded 262144 bytes") {
				t.Errorf("%s: %s with an endless header = %v, want the header limit", path, provider, err)
			}
		}
	}
}

// endProviderTimeoutWhen makes the provider timeout end when waiting is closed,
// so that no test depends on how fast the machine is. It calls ready before
// the provider's code starts, and release to end that code, which would
// otherwise still use the HTTP client while the test puts it back.
func endProviderTimeoutWhen(t *testing.T, ready func() (waiting <-chan struct{}, release func())) {
	t.Helper()
	previous := withProviderTimeout
	t.Cleanup(func() { withProviderTimeout = previous })
	withProviderTimeout = func(run func() error) error {
		waiting, release := ready()
		ended := make(chan struct{})
		go func() { defer close(ended); _ = run() }()
		select {
		case <-waiting:
		case <-ended:
			t.Error("the provider's code ended before the provider timeout")
		case <-time.After(time.Minute):
			t.Error("the provider's code did not start to wait")
		}
		release()
		<-ended
		return errProviderTimeout
	}
}

// bodyWatcher is a transport that closes reading when the body of an answer is
// read, which is after the send recorder has seen its status.
type bodyWatcher struct {
	next    http.RoundTripper
	reading chan struct{}
}

func (w *bodyWatcher) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := w.next.RoundTrip(request)
	if err == nil {
		response.Body = &watchedBody{ReadCloser: response.Body, read: sync.OnceFunc(func() { close(w.reading) })}
	}
	return response, err
}

type watchedBody struct {
	io.ReadCloser
	read func()
}

func (b *watchedBody) Read(p []byte) (int, error) {
	b.read()
	return b.ReadCloser.Read(p)
}

// A webhook that accepts the alert and then neither ends its answer nor
// reaches the limit has delivered it once the provider timeout ends. A
// provider that parses the answer has not.
func TestSlowAnswerOfAWebhookIsADelivery(t *testing.T) {
	server := newProviderServer(t)
	endProviderTimeoutWhen(t, func() (<-chan struct{}, func()) {
		answerEnds := make(chan struct{})
		server.set(false, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "{")
			_ = http.NewResponseController(w).Flush()
			<-answerEnds
		})
		recorder := http.DefaultClient.Transport.(*recordedTransport)
		watcher := &bodyWatcher{next: recorder.next, reading: make(chan struct{})}
		recorder.next = watcher
		return watcher.reading, func() { close(answerEnds) }
	})
	for path, send := range childSends(t) {
		for provider, delivered := range map[string]bool{"generic": true, "ntfy": false} {
			if err := send(providerExampleURLs[provider]); (err == nil) != delivered {
				t.Errorf("%s: %s with an answer that does not end = %v, want delivered = %t", path, provider, err, delivered)
			}
		}
	}
}

// A webhook that accepts an alert and keeps answering gets it once.
func TestWebhookThatKeepsAnsweringGetsAnAlertOnce(t *testing.T) {
	server := newProviderServer(t)
	notifier, db, _ := queuedManagedDelivery(t, "generic+https://target.example/hook")
	useProviderProxy(t, server)
	useRealChild(t)
	var sent atomic.Int64
	server.set(false, endlessAnswer(&sent, ""))
	for range 2 {
		if err := notifier.Drain(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if row := onlyOutboxRow(t, db); row.sent == "" || row.attempts != 0 || row.deferrals != 0 {
		t.Fatalf("outbox row = %+v, want one delivery", row)
	}
	if got := server.requests(); len(got) != 1 {
		t.Fatalf("the webhook received %v, want one request", got)
	}
}
