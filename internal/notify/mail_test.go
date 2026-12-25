package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containrrr/shoutrrr/pkg/router"
	"github.com/containrrr/shoutrrr/pkg/types"
	"github.com/crypt0rr/edgewatch/internal/store"
)

// mailServer is a local mail server. It reports each session when it ends:
// the commands, and the messages with their headers.
type mailServer struct {
	address     string
	certificate *tls.Certificate // offers STARTTLS
	implicitTLS bool
	// answers replaces the answer to a command, or the greeting for "".
	answers map[string]func(net.Conn)

	sessions chan []string
}

func startMailServer(t *testing.T, server *mailServer) *mailServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.address = listener.Addr().String()
	server.sessions = make(chan []string, 16)
	var sessions sync.WaitGroup
	t.Cleanup(func() { _ = listener.Close(); sessions.Wait() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			sessions.Go(func() { server.serve(connection) })
		}
	}()
	return server
}

func (s *mailServer) url(parameters string) string {
	return "smtp://" + s.address + "/?fromAddress=from%40host.tld&toAddresses=to%40host.tld" + parameters
}

func (s *mailServer) nextSession(t *testing.T) []string {
	t.Helper()
	select {
	case session := <-s.sessions:
		return session
	case <-time.After(time.Minute):
		t.Fatal("the mail server ended no session")
		return nil
	}
}

func (s *mailServer) serve(connection net.Conn) {
	defer func() { _ = connection.Close() }()
	if s.implicitTLS {
		connection = tls.Server(connection, &tls.Config{Certificates: []tls.Certificate{*s.certificate}})
	}
	var session []string
	defer func() { s.sessions <- session }()
	answer := func(command, text string) {
		if own := s.answers[command]; own != nil {
			own(connection)
			return
		}
		_, _ = io.WriteString(connection, text+"\r\n")
	}
	answer("", "220 mail.example ESMTP")
	reader := bufio.NewReader(connection)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		session = append(session, line)
		switch command, _, _ := strings.Cut(line, " "); command {
		case "EHLO":
			extensions := "250-mail.example\r\n250-AUTH PLAIN CRAM-MD5 XOAUTH2\r\n"
			if _, secure := connection.(*tls.Conn); s.certificate != nil && !secure {
				extensions += "250-STARTTLS\r\n"
			}
			answer(command, extensions+"250 8BITMIME")
		case "STARTTLS":
			answer(command, "220 go ahead")
			connection = tls.Server(connection, &tls.Config{Certificates: []tls.Certificate{*s.certificate}})
			reader = bufio.NewReader(connection)
		case "AUTH":
			if line == "AUTH CRAM-MD5" {
				_, _ = io.WriteString(connection, "334 PDEyMzQ+\r\n")
				response, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				session = append(session, strings.TrimRight(response, "\r\n"))
			}
			answer(command, "235 welcome")
		case "DATA":
			_, _ = io.WriteString(connection, "354 go ahead\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				line = strings.TrimRight(line, "\r\n")
				session = append(session, line)
				if line == "." {
					break
				}
			}
			answer(command, "250 queued")
		case "QUIT":
			answer(command, "221 bye")
			return
		default:
			answer(line, "250 ok")
		}
	}
}

// endlessReply sends start and then keeps sending the same text.
func endlessReply(sent *atomic.Int64, start, text string) func(net.Conn) {
	chunk := strings.Repeat(text, 64<<10/len(text))
	return func(connection net.Conn) {
		sent.Store(0)
		_, _ = io.WriteString(connection, start)
		for sent.Load() < endlessLimit {
			n, err := io.WriteString(connection, chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}
}

// EdgeWatch reads a limited amount from a mail server, in whatever part of
// the session the server does not stop.
func TestMailServerAnswersAreLimited(t *testing.T) {
	var sent atomic.Int64
	for _, tc := range []struct {
		name, command string
		reply         func(net.Conn)
	}{
		{"greeting without a line end", "", endlessReply(&sent, "220 ", "a")},
		{"greeting with endless lines", "", endlessReply(&sent, "", "220-hello\r\n")},
		{"endless extensions", "EHLO", endlessReply(&sent, "", "250-EXTENSION\r\n")},
		{"endless answer to a recipient", "RCPT TO:<to@host.tld>", endlessReply(&sent, "250 ", "a")},
		{"endless lines after the message", "DATA", endlessReply(&sent, "", "250-queued\r\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){tc.command: tc.reply}})
			err := sendFromChild(server.url(""), "m")
			if err == nil || !strings.Contains(err.Error(), errProviderAnswerTooLong.Error()) || failureClass(err) != store.DeliveryClassProvider {
				t.Fatalf("send = %v, want a provider failure for a long answer", err)
			}
			if got := sent.Load(); got >= endlessLimit {
				t.Fatalf("the send read an endless answer of %d bytes", got)
			}
		})
	}
}

// Nothing that the server does after it accepted the message for the last
// recipient changes that the alert is delivered.
func TestAcceptedMailIsDeliveredWhateverFollows(t *testing.T) {
	var sent atomic.Int64
	for _, tc := range []struct {
		name, command string
		reply         func(net.Conn)
	}{
		{"endless answer to the message", "DATA", endlessReply(&sent, "250 ", "a")},
		{"endless answer to QUIT", "QUIT", endlessReply(&sent, "221 ", "a")},
		{"error answer to QUIT", "QUIT", func(connection net.Conn) { _, _ = io.WriteString(connection, "421 too late\r\n") }},
		{"closed connection", "QUIT", func(connection net.Conn) { _ = connection.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){tc.command: tc.reply}})
			if err := sendFromChild(server.url(""), "m"); err != nil {
				t.Fatalf("send of an accepted message = %v", err)
			}
		})
	}
	t.Run("no answer until the provider timeout", func(t *testing.T) {
		quit, hangUp := make(chan struct{}), make(chan struct{})
		server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){"QUIT": func(connection net.Conn) {
			close(quit)
			<-hangUp
			_ = connection.Close()
		}}})
		endProviderTimeoutWhen(t, func() (<-chan struct{}, func()) {
			return quit, func() { close(hangUp) }
		})
		if err := sendFromChild(server.url(""), "m"); err != nil {
			t.Fatalf("send of an accepted message = %v", err)
		}
	})
}

// A server that refuses a recipient, or the message, fails the send.
func TestRefusedMailIsAFailure(t *testing.T) {
	refuse := func(connection net.Conn) { _, _ = io.WriteString(connection, "550 no\r\n") }
	for _, command := range []string{"", "MAIL FROM:<from@host.tld> BODY=8BITMIME", "RCPT TO:<second@host.tld>", "DATA", "AUTH"} {
		server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){command: refuse}})
		rawURL := strings.Replace(server.url("&auth=Plain"), "toAddresses=to%40host.tld", "toAddresses=to%40host.tld,second%40host.tld", 1)
		rawURL = strings.Replace(rawURL, "smtp://", "smtp://user:secret@", 1)
		if err := sendFromChild(rawURL, "m"); err == nil || !strings.Contains(err.Error(), "550 ") {
			t.Errorf("send with a refused %q = %v", command, err)
		}
	}
}

var (
	mailDate     = regexp.MustCompile(`^Date: .+$`)
	mailBoundary = regexp.MustCompile(`(boundary=|^--)[0-9A-Za-z]+`)
)

// comparableSession replaces what differs between two sends of one message,
// and sorts its headers, which Shoutrrr writes in a random order.
func comparableSession(session []string) string {
	lines := slices.Clone(session)
	headers := -1
	for index, line := range lines {
		lines[index] = mailBoundary.ReplaceAllString(mailDate.ReplaceAllString(line, "Date: now"), "${1}boundary")
		switch {
		case line == "DATA":
			headers = index + 1
		case line == "" && headers >= 0:
			slices.Sort(lines[headers:index])
			headers = -1
		}
	}
	return strings.Join(lines, "\n")
}

// EdgeWatch sends the same mail as Shoutrrr's SMTP service, which reads and
// validates the settings of a destination.
func TestMailMatchesShoutrrrService(t *testing.T) {
	for name, tc := range map[string]struct{ user, parameters string }{
		"defaults":     {"", ""},
		"all settings": {"", "&fromName=Edge%20Watch&usehtml=yes&clienthost=scanner.example&subject=ignored&starttls=no&encryption=None"},
		"host name":    {"", "&clienthost=auto"},
		"login":        {"user:secret@", ""},
		"CRAM-MD5":     {"user:secret@", "&auth=CRAMMD5"},
		"OAuth2":       {"user:token@", "&auth=OAuth2"},
		"no login":     {"user:secret@", "&auth=None"},
	} {
		t.Run(name, func(t *testing.T) {
			server := startMailServer(t, &mailServer{})
			rawURL := strings.Replace(server.url(tc.parameters), "smtp://", "smtp://"+tc.user, 1)
			rawURL = strings.Replace(rawURL, "toAddresses=to%40host.tld", "toAddresses=first%2Btag%40host.tld,second%40host.tld", 1)
			message := "New port\n.\n- host tcp/443: closed -> öpen\n"
			service, err := (&router.ServiceRouter{}).Locate(rawURL)
			if err != nil {
				t.Fatal(err)
			}
			if err := service.Send(message, &types.Params{"title": notificationTitle}); err != nil {
				t.Fatal(err)
			}
			want := comparableSession(server.nextSession(t))
			if err := sendFromChild(rawURL, message); err != nil {
				t.Fatal(err)
			}
			got := comparableSession(server.nextSession(t))
			if got != want || !strings.Contains(got, "\nQUIT") {
				t.Fatalf("session:\n%s\nwant that of Shoutrrr:\n%s", got, want)
			}
		})
	}
}

// The limit is on the network connection, so TLS and a login work as before,
// and the server's certificate is checked.
func TestMailOverTLS(t *testing.T) {
	certificate, _ := testDestinationCertificate(t, "localhost")
	authorities := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(authorities, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	useRealChild(t)
	for name, implicit := range map[string]bool{"STARTTLS": false, "implicit TLS": true} {
		t.Run(name, func(t *testing.T) {
			server := startMailServer(t, &mailServer{certificate: &certificate, implicitTLS: implicit})
			parsed, err := url.Parse(server.url(""))
			if err != nil {
				t.Fatal(err)
			}
			parsed.User = url.UserPassword("user", "secret")
			parsed.Host = "localhost:" + parsed.Port()
			if implicit {
				parsed.RawQuery += "&encryption=ImplicitTLS"
			}
			var failure *store.DeliveryFailure
			if err := safeSend(parsed.String(), "m"); !errors.As(err, &failure) || failure.Class != store.DeliveryClassTLS {
				t.Fatalf("send to a server with an unknown certificate = %v, want a TLS failure", err)
			}
			server.nextSession(t)
			t.Setenv("SSL_CERT_FILE", authorities)
			if err := safeSendContext(context.Background(), parsed.String(), "m"); err != nil {
				t.Fatal(err)
			}
			session := strings.Join(server.nextSession(t), "\n")
			if !strings.Contains(session, "\nAUTH PLAIN AHVzZXIAc2VjcmV0\n") || !strings.HasSuffix(session, "\nQUIT") || strings.Contains(session, "STARTTLS") == implicit {
				t.Fatalf("session:\n%s", session)
			}
		})
	}
}
