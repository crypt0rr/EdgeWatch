package notify

import (
	"errors"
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
//
// It also remembers that the provider has accepted the alert, so that a send
// that times out after that is not repeated.
type sendRecorder struct {
	next http.RoundTripper

	mu            sync.Mutex
	failures      []recordedFailure
	statusDecides bool
	accepted      bool
}

type recordedFailure struct {
	// response is the answer that failed, and nil for a transport error.
	response *http.Response
	err      error
}

// recordSend puts a recorder in front of the transport of the default HTTP
// client, which every provider with an unreported failure uses, and limits
// the answers that the client reads with limitAnswers. Call it after
// the destination guards, which need the plain transport. Restoring the
// guards also removes the recorder.
func recordSend() *sendRecorder {
	recorder := &sendRecorder{next: limitAnswers(http.DefaultClient.Transport)}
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
	default:
		r.answered()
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

// accept records that the provider has accepted the alert.
func (r *sendRecorder) accept() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepted = true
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
// first request that failed when the provider reported none. A provider that
// did not finish in time after it accepted the alert has delivered it.
func (r *sendRecorder) result(err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if errors.Is(err, errProviderTimeout) && r.accepted {
		return nil
	}
	if err != nil {
		return err
	}
	if len(r.failures) > 0 {
		return r.failures[0].err
	}
	return nil
}
