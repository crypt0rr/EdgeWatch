package notify

import (
	"errors"
	"io"
	"net"
	"net/http"
)

const (
	// maxProviderAnswer is how much EdgeWatch reads of one HTTP answer of a
	// provider, after decompression, and of everything that a mail server
	// sends during one delivery. An answer to an alert is far smaller; the
	// largest one is the list of rooms that a Matrix account has joined.
	maxProviderAnswer = 1 << 20
	// maxProviderAnswerHeader is how much it reads of the header of an answer.
	maxProviderAnswerHeader = 256 << 10
)

// errProviderAnswerTooLong reports a mail server that sent more than
// maxProviderAnswer bytes.
var errProviderAnswerTooLong = errors.New("the provider's answer is too long")

// answerLimiter is an HTTP transport whose answers end after
// maxProviderAnswer bytes. The provider's code sees a complete answer: one
// that needs only the status is not affected, and one that parses the answer
// reports that it is not valid.
type answerLimiter struct {
	next http.RoundTripper
}

// limitAnswers limits the header and the body of the answers of next, which
// is the default transport when it is nil. It leaves next itself unchanged.
func limitAnswers(next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	if transport, ok := next.(*http.Transport); ok {
		limited := transport.Clone()
		limited.MaxResponseHeaderBytes = maxProviderAnswerHeader
		next = limited
	}
	return &answerLimiter{next: next}
}

// RoundTrip implements http.RoundTripper.
func (l *answerLimiter) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := l.next.RoundTrip(request)
	if err == nil {
		response.Body = &limitedAnswer{Reader: io.LimitReader(response.Body, maxProviderAnswer), Closer: response.Body}
	}
	return response, err
}

type limitedAnswer struct {
	io.Reader
	io.Closer
}

// limitProviderClient limits the answers to the HTTP client that a provider
// created for itself. The default client has the limit from recordSend. Call
// it after guardProviderClient, which needs the plain transport.
func limitProviderClient(service any) {
	provider, ok := service.(guardedHTTPClient)
	if !ok {
		return
	}
	if client := provider.GetHTTPClient(); client != nil && client != http.DefaultClient {
		client.Transport = limitAnswers(client.Transport)
	}
}

// limitedConn is a connection that fails after its server has sent more than
// maxProviderAnswer bytes. One goroutine reads from it.
type limitedConn struct {
	net.Conn
	received int
}

func (c *limitedConn) Read(p []byte) (int, error) {
	left := maxProviderAnswer - c.received
	if left <= 0 {
		return 0, errProviderAnswerTooLong
	}
	n, err := c.Conn.Read(p[:min(len(p), left)])
	c.received += n
	return n, err
}
