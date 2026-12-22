package notify

import (
	"fmt"
	"net/http"
	"sync"
)

// sendRecorder is the HTTP transport of one send. It remembers the requests
// that failed, because a nil error from a provider does not prove delivery:
// Shoutrrr's Telegram service returns nil after a refused connection and after
// an error answer that is not Telegram's JSON.
//
// A failure stays recorded when a later request succeeds. A Telegram URL with
// several chats sends one request for each chat, and the alert is not
// delivered while one of them failed.
type sendRecorder struct {
	next http.RoundTripper

	mu       sync.Mutex
	failures []recordedFailure
}

type recordedFailure struct {
	// response is the answer that failed, and nil for a transport error.
	response *http.Response
	err      error
}

// recordSend puts a recorder in front of the transport of the default HTTP
// client, which every provider with an unreported failure uses. Call it after
// the destination guards, which need the plain transport. Restoring the
// guards also removes the recorder.
func recordSend() *sendRecorder {
	next := http.DefaultClient.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	recorder := &sendRecorder{next: next}
	http.DefaultClient.Transport = recorder
	if check := http.DefaultClient.CheckRedirect; check != nil {
		http.DefaultClient.CheckRedirect = recorder.redirectCheck(check)
	}
	return recorder
}

// RoundTrip implements http.RoundTripper.
func (r *sendRecorder) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Response != nil {
		// The client follows the redirect in this answer, so the answer to
		// this request is the one that counts.
		r.forget(request.Response)
	}
	response, err := r.next.RoundTrip(request)
	switch {
	case err != nil:
		r.record(nil, err)
	case response.StatusCode < 200 || response.StatusCode > 299:
		r.record(response, fmt.Errorf("the provider answered with HTTP status %d", response.StatusCode))
	}
	return response, err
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
// first request that failed when the provider reported none.
func (r *sendRecorder) result(err error) error {
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.failures) > 0 {
		return r.failures[0].err
	}
	return nil
}
