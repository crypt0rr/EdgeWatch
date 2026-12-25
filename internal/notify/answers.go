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

// limitedConn is a connection that fails after its server has sent as many
// bytes as left holds, which the connections of one delivery share. One
// goroutine reads from them.
type limitedConn struct {
	net.Conn
	left *int
}

func (c *limitedConn) Read(p []byte) (int, error) {
	if *c.left <= 0 {
		return 0, errProviderAnswerTooLong
	}
	n, err := c.Conn.Read(p[:min(len(p), *c.left)])
	*c.left -= n
	return n, err
}
