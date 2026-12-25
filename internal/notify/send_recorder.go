package notify

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// errMessageNotRedirected reports a redirect after which the client would not
// send the message again.
var errMessageNotRedirected = errors.New("the provider redirected the request without the message")

// errPartialDelivery reports a message that some of the recipients of one
// destination received. It does not wrap the reason, because nothing may
// handle this outcome as the failure of the whole send.
var errPartialDelivery = errors.New("the message did not reach every recipient")

// statusError is the error of an answer with an HTTP status outside 2xx.
type statusError struct{ status int }

func (e *statusError) Error() string {
	return fmt.Sprintf("the provider answered with HTTP status %d", e.status)
}

// sendRecorder follows the requests of one send, through the HTTP clients
// that it watches. It remembers the requests that failed, because a nil error
// from a provider does not prove delivery: Shoutrrr's Telegram service returns
// nil after a refused connection and after an error answer that is not
// Telegram's JSON. The status of a failed request also names the class of a
// failure that the provider reports in its own words.
//
// A failure stays recorded when a later request succeeds. A Telegram URL with
// several chats sends one request for each chat, and the alert is not
// delivered while one of them failed.
//
// It also remembers that the provider has accepted the alert, so that a send
// that times out after that is not repeated, and that some recipients of a
// mail have received it, so that they do not get it again.
type sendRecorder struct {
	mu            sync.Mutex
	failures      []recordedFailure
	statusDecides bool
	accepted      bool
	partly        bool
}

type recordedFailure struct {
	// response is the answer that failed, and nil for a transport error.
	response *http.Response
	err      error
}

// recordSend watches the default HTTP client, which every provider with an
// unreported failure uses. Call it after the destination guards, which need
// the plain transport. Restoring the guards also removes the recorder.
func recordSend() *sendRecorder {
	recorder := &sendRecorder{}
	recorder.watch(http.DefaultClient)
	return recorder
}

// watch puts the recorder in front of the transport of client, and limits the
// answers that the client reads with limitAnswers.
func (r *sendRecorder) watch(client *http.Client) {
	client.Transport = &recordedTransport{recorder: r, next: limitAnswers(client.Transport)}
	if check := client.CheckRedirect; check != nil {
		client.CheckRedirect = r.redirectCheck(check)
	}
}

// watchProviderClient watches the HTTP client that a provider created for
// itself. recordSend watches the default client. Call it after
// guardProviderClient, which needs the plain transport.
func (r *sendRecorder) watchProviderClient(service any) {
	provider, ok := service.(guardedHTTPClient)
	if !ok {
		return
	}
	if client := provider.GetHTTPClient(); client != nil && client != http.DefaultClient {
		r.watch(client)
	}
}

// recordedTransport is the transport of an HTTP client that a recorder
// watches.
type recordedTransport struct {
	recorder *sendRecorder
	next     http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (t *recordedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	r := t.recorder
	if request.Response != nil {
		// The client follows the redirect in this answer, so the answer to
		// this request is the one that counts.
		r.forget(request.Response)
		if dropsMessage(request) {
			r.record(nil, errMessageNotRedirected)
			return nil, errMessageNotRedirected
		}
	}
	response, err := t.next.RoundTrip(request)
	switch {
	case err != nil:
		r.record(nil, err)
	case response.StatusCode < 200 || response.StatusCode > 299:
		r.record(response, &statusError{status: response.StatusCode})
	default:
		r.answered()
	}
	return response, err
}

// dropsMessage reports whether request, which follows a redirect, leaves out
// the message that the redirected request had. Go's client follows the status
// codes 301, 302, and 303 with a GET without a body, and only 307 and 308 with
// the same request. The page that such a GET reaches, such as the sign-in page
// of a proxy, says nothing about the message. Join takes the message in the
// address of a POST without a body, so the change of the method counts too.
func dropsMessage(request *http.Request) bool {
	redirected := request.Response.Request
	if redirected == nil || isAppsScriptOutput(redirected, request.URL) {
		return false
	}
	return request.Method != redirected.Method || hasBody(redirected) && !hasBody(request)
}

func hasBody(request *http.Request) bool {
	return request.Body != nil && request.Body != http.NoBody
}

// isAppsScriptOutput reports whether redirected is a POST to a Google Apps
// Script web app and target the output of its script. Google runs the script
// with the message first, and then redirects to a one-time address that serves
// what the script returned:
// https://developers.google.com/apps-script/guides/content#redirects. A web
// app that does not run the script, because it needs a sign-in, redirects to
// another host.
func isAppsScriptOutput(redirected *http.Request, target *url.URL) bool {
	isHTTPS := func(address *url.URL, host string) bool {
		return address.Scheme == "https" && strings.EqualFold(address.Hostname(), host)
	}
	return redirected.Method == http.MethodPost &&
		isHTTPS(redirected.URL, "script.google.com") && isHTTPS(target, "script.googleusercontent.com")
}

// redirectCheck records why check refused a redirect in place of the redirect
// itself.
func (r *sendRecorder) redirectCheck(check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(request *http.Request, via []*http.Request) error {
		err := check(request, via)
		if err != nil {
			r.forget(request.Response)
			r.record(request.Response, err)
		}
		return err
	}
}

// accept records that the provider has accepted the alert.
func (r *sendRecorder) accept() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepted = true
}

// acceptRecipient records that one of several recipients has received the
// alert.
func (r *sendRecorder) acceptRecipient() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.partly = true
}

// acceptOnStatus makes a 2xx status accept the alert. It is for a provider
// that sends one request and uses nothing else of the answer.
func (r *sendRecorder) acceptOnStatus() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statusDecides = true
}

// answered records a 2xx status.
func (r *sendRecorder) answered() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepted = r.accepted || r.statusDecides
}

func (r *sendRecorder) record(response *http.Response, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures = append(r.failures, recordedFailure{response: response, err: err})
}

func (r *sendRecorder) forget(response *http.Response) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for index, failure := range r.failures {
		if failure.response == response {
			r.failures = append(r.failures[:index], r.failures[index+1:]...)
			return
		}
	}
}

// result returns the outcome of a send: the provider's own error, or the
// first request that failed when the provider reported none. It joins that
// request to the provider's error, because the request says more about the
// class of the failure. A provider that did not finish in time after it
// accepted the alert has delivered it, and a send that failed after some
// recipients received the alert is errPartialDelivery.
func (r *sendRecorder) result(err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case errors.Is(err, errProviderTimeout) && r.accepted:
		return nil
	case err != nil && r.partly:
		return errPartialDelivery
	case len(r.failures) == 0 || errors.Is(err, errProviderTimeout):
		return err
	}
	return errors.Join(r.failures[0].err, err)
}
