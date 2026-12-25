package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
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
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
	"golang.org/x/net/dns/dnsmessage"
)

// mailServer is a local mail server. It reports each session when it ends:
// the commands, and the messages with their headers.
type mailServer struct {
	address     string
	certificate *tls.Certificate // offers STARTTLS
	implicitTLS bool
	// answers replaces the answer to a command, or the greeting for "".
	answers   map[string]func(net.Conn)
	answersMu sync.Mutex

	sessions chan []string
}

func startMailServer(t *testing.T, server *mailServer) *mailServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.address = listener.Addr().String()
	server.sessions = make(chan []string, 64)
	var sessions sync.WaitGroup
	t.Cleanup(func() { _ = listener.Close(); sessions.Wait() })
	sessions.Go(func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			sessions.Go(func() { server.serve(connection) })
		}
	})
	return server
}

func (s *mailServer) url(parameters string) string {
	return "smtp://" + s.address + "/?fromAddress=from%40host.tld&toAddresses=to%40host.tld" + parameters
}

// urlTo is the URL of a destination with these recipients.
func (s *mailServer) urlTo(recipients ...string) string {
	for index, recipient := range recipients {
		recipients[index] = url.QueryEscape(recipient)
	}
	return "smtp://" + s.address + "/?fromAddress=from%40host.tld&toAddresses=" + strings.Join(recipients, ",")
}

// recipientsServed returns, for the sessions that a finished send had, who the
// server got a message for, and how often.
func (s *mailServer) recipientsServed(t *testing.T, sessions int) map[string]int {
	t.Helper()
	served := map[string]int{}
	for range sessions {
		recipient := ""
		for _, line := range s.nextSession(t) {
			if address, found := strings.CutPrefix(line, "RCPT TO:"); found {
				recipient = strings.Trim(address, "<>")
			} else if line == "DATA" {
				served[recipient]++
			}
		}
	}
	select {
	case session := <-s.sessions:
		t.Errorf("another session: %q", session)
	default:
	}
	return served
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
		s.answersMu.Lock()
		own := s.answers[command]
		s.answersMu.Unlock()
		if own != nil {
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

// A server that refuses the session, the sender, the message, or the login
// fails the send.
func TestRefusedMailIsAFailure(t *testing.T) {
	refuse := func(connection net.Conn) { _, _ = io.WriteString(connection, "550 no\r\n") }
	for _, command := range []string{"", "MAIL FROM:<from@host.tld> BODY=8BITMIME", "DATA", "AUTH"} {
		server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){command: refuse}})
		rawURL := strings.Replace(server.urlTo("to@host.tld", "second@host.tld")+"&auth=Plain", "smtp://", "smtp://user:secret@", 1)
		if err := sendFromChild(rawURL, "m"); err == nil || !strings.Contains(err.Error(), "550 ") {
			t.Errorf("send with a refused %q = %v", command, err)
		}
	}
}

const refuseLeft = "RCPT TO:<left@host.tld>"

// A server that refuses one recipient gets the message for the others. The
// alert is sent, so nobody gets it again, and the destination shows that a
// recipient is missing, without its address or the server's answer.
func TestRefusedRecipientDoesNotStopTheOthers(t *testing.T) {
	server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){refuseLeft: func(connection net.Conn) {
		_, _ = io.WriteString(connection, "550 5.1.1 left@host.tld is not here\r\n")
	}}})
	notifier, db, created := queuedManagedDelivery(t, server.urlTo("soc@host.tld", "left@host.tld", "oncall@host.tld"))
	useRealChild(t)
	ctx := context.Background()
	want := map[string]int{"soc@host.tld": 1, "oncall@host.tld": 1}
	if err := notifier.Drain(ctx); err != nil {
		t.Fatalf("drain = %v, want a sent alert", err)
	}
	if got := server.recipientsServed(t, 1); !maps.Equal(got, want) {
		t.Fatalf("recipients = %v, want %v", got, want)
	}
	if row := onlyOutboxRow(t, db); row.sent == "" || row.attempts != 0 || row.deferrals != 0 || row.code != "" {
		t.Fatalf("outbox row = %+v, want a sent alert", row)
	}
	view, err := defaultNotifier(notifier).Destination(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if view.LastErrorCode != "partly_delivered" || view.LastErrorClass != store.DeliveryClassRecipients || view.LastFailureAt == "" || view.LastSuccessAt == "" || view.TerminalFailures != 0 || view.Retrying != 0 || view.Pending != 0 {
		t.Fatalf("destination = %+v, want a success and a missing recipient", view)
	}

	// Nothing is left to send.
	if err := notifier.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if got := server.recipientsServed(t, 0); len(got) != 0 {
		t.Fatalf("a later pass sent to %v", got)
	}

	// A destination test reports the missing recipient too.
	testErr := defaultNotifier(notifier).TestDestination(ctx, created.ID)
	if !errors.Is(testErr, store.ErrDeliveryPartial) || errors.Is(testErr, store.ErrDeliveryProvider) {
		t.Fatalf("destination test = %v, want a missing recipient", testErr)
	}
	if got := server.recipientsServed(t, 1); !maps.Equal(got, want) {
		t.Fatalf("recipients of the test = %v, want %v", got, want)
	}
	shown := fmt.Sprintf("%v\n%+v\n%s", testErr, view, storedNotificationText(t, db))
	for _, private := range []string{"host.tld", "550", "5.1.1", "not here"} {
		if strings.Contains(shown, private) {
			t.Errorf("%q is in %s", private, shown)
		}
	}
	summary, err := defaultNotifier(notifier).TestSummary(ctx)
	if summary.Tested != 1 || summary.Failed != 1 || !errors.Is(err, store.ErrDeliveryPartial) {
		t.Fatalf("test of all destinations = %+v, %v; want one failure", summary, err)
	}

	// A later alert that reaches everybody clears the failure's class.
	server.answersMu.Lock()
	server.answers = nil
	server.answersMu.Unlock()
	if err := db.System().QueueEvent(ctx, managedKey(created.ID, created.Revision), model.Event{Type: "port-opened", Job: "edge", TenantID: store.DefaultTenantID, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := notifier.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if view, err = defaultNotifier(notifier).Destination(ctx, created.ID); err != nil || view.LastErrorCode != "" || view.LastErrorClass != "" {
		t.Fatalf("destination after a full delivery = %+v, %v", view, err)
	}
}

// An alert that no recipient got is retried, with the class of the first
// refusal.
func TestMailThatEverybodyRefusesIsRetried(t *testing.T) {
	for reply, class := range map[string]string{
		"550 no such user": store.DeliveryClassRejected,
		"452 mailbox full": store.DeliveryClassServerError,
		"530 log in first": store.DeliveryClassCredentials,
	} {
		refuse := func(connection net.Conn) { _, _ = io.WriteString(connection, reply+"\r\n") }
		server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){"RCPT TO:<first@host.tld>": refuse, "RCPT TO:<second@host.tld>": refuse}})
		notifier, db, created := queuedManagedDelivery(t, server.urlTo("first@host.tld", "second@host.tld"))
		useChildInProcess(t)
		if err := notifier.Drain(context.Background()); !errors.Is(err, store.ErrDeliveryProvider) {
			t.Fatalf("%s: drain = %v, want a failure", reply, err)
		}
		if row := onlyOutboxRow(t, db); row.sent != "" || row.attempts != 1 || row.code != "delivery_failed" {
			t.Fatalf("%s: outbox row = %+v, want a retry", reply, row)
		}
		if view, err := defaultNotifier(notifier).Destination(context.Background(), created.ID); err != nil || view.LastErrorClass != class {
			t.Fatalf("%s: destination = %+v, %v; want class %q", reply, view, err, class)
		}
	}
}

// A server that ends the session, for one recipient or after each message,
// does not keep the message from the recipients that follow, and nobody gets
// it twice.
func TestMailGoesOnInANewSession(t *testing.T) {
	const sender = "MAIL FROM:<from@host.tld> BODY=8BITMIME"
	hangUp := func(text string) func(net.Conn) {
		return func(connection net.Conn) {
			_, _ = io.WriteString(connection, text)
			_ = connection.Close()
		}
	}
	everySecond := func(second func(net.Conn)) func(net.Conn) {
		var count atomic.Int32
		return func(connection net.Conn) {
			if count.Add(1)%2 == 0 {
				second(connection)
				return
			}
			_, _ = io.WriteString(connection, "250 ok\r\n")
		}
	}
	for _, tc := range []struct {
		name, command string
		answer        func(net.Conn)
		served        map[string]int
		sessions      int
		partial       bool
	}{
		{"closes after a refusal", refuseLeft, hangUp("550 no\r\n"), map[string]int{"soc@host.tld": 1, "oncall@host.tld": 1}, 2, true},
		{"closes instead of refusing", refuseLeft, hangUp(""), map[string]int{"soc@host.tld": 1, "oncall@host.tld": 1}, 3, true},
		{"one message in a session", sender, everySecond(hangUp("421 one message only\r\n")), map[string]int{"soc@host.tld": 1, "left@host.tld": 1, "oncall@host.tld": 1}, 3, false},
		{"one message in a session, without a reply", sender, everySecond(hangUp("")), map[string]int{"soc@host.tld": 1, "left@host.tld": 1, "oncall@host.tld": 1}, 3, false},
		// The outcome of a message that the server got and did not answer is
		// not known, so it is not sent again.
		{"closes after a message", "DATA", everySecond(hangUp("")), map[string]int{"soc@host.tld": 1, "left@host.tld": 1, "oncall@host.tld": 1}, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){tc.command: tc.answer}})
			err := sendFromChild(server.urlTo("soc@host.tld", "left@host.tld", "oncall@host.tld"), "m")
			if errors.Is(err, errPartialDelivery) != tc.partial || !tc.partial && err != nil {
				t.Fatalf("send = %v, want partial = %t", err, tc.partial)
			}
			if got := server.recipientsServed(t, tc.sessions); !maps.Equal(got, tc.served) {
				t.Fatalf("recipients = %v, want %v", got, tc.served)
			}
		})
	}
}

// Somebody has the message when the provider timeout ends the send, so it is
// not sent again.
func TestMailTimeoutAfterTheFirstRecipientIsPartial(t *testing.T) {
	previous := notificationProviderTimeout
	t.Cleanup(func() { notificationProviderTimeout = previous })
	finished := make(chan struct{})
	server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){refuseLeft: func(connection net.Conn) {
		<-finished
		_, _ = io.WriteString(connection, "550 no\r\n")
	}}})
	// The abandoned sends of this process go on when the server answers, and
	// end in the same session. A notification child exits instead.
	t.Cleanup(func() { close(finished) })

	notificationProviderTimeout = 300 * time.Millisecond
	if err := sendFromChild(server.urlTo("left@host.tld", "soc@host.tld"), "m"); !errors.Is(err, errProviderTimeout) {
		t.Fatalf("send = %v, want a timeout", err)
	}
	// A busy machine may need longer to serve the first recipient.
	err := errProviderTimeout
	for errors.Is(err, errProviderTimeout) && notificationProviderTimeout < 30*time.Second {
		notificationProviderTimeout *= 2
		err = sendFromChild(server.urlTo("soc@host.tld", "left@host.tld"), "m")
	}
	if !errors.Is(err, errPartialDelivery) {
		t.Fatalf("send = %v, want a partial delivery", err)
	}
}

// Every session looks its server up through the default resolver, in which
// the destination policy checks the addresses. A name that leads elsewhere by
// then ends the send, and the recipients before it keep their message.
func TestEveryMailSessionUsesTheCheckedResolver(t *testing.T) {
	server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){refuseLeft: func(connection net.Conn) { _ = connection.Close() }}})
	var queries atomic.Int32
	dns := startDestinationDNSTestServer(t, func(query []byte, _ string) []byte {
		var message dnsmessage.Message
		if err := message.Unpack(query); err != nil || len(message.Questions) != 1 {
			return nil
		}
		question := message.Questions[0]
		if question.Type != dnsmessage.TypeA {
			return testDNSResponse(t, query, dnsmessage.RCodeSuccess, false)
		}
		if queries.Add(1) > 1 {
			return testDNSResponse(t, query, dnsmessage.RCodeNameError, false)
		}
		return testDNSResponse(t, query, dnsmessage.RCodeSuccess, false, testARecord(t, question.Name.String(), "127.0.0.1"))
	})
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialDestinationTestAddress(ctx, network, dns.address)
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })
	_, port, err := net.SplitHostPort(server.address)
	if err != nil {
		t.Fatal(err)
	}
	rawURL := strings.Replace(server.urlTo("soc@host.tld", "left@host.tld", "oncall@host.tld"), server.address, "mail.example.:"+port, 1)
	if err := sendFromChild(rawURL, "m"); !errors.Is(err, errPartialDelivery) {
		t.Fatalf("send = %v, want a partial delivery", err)
	}
	if got := server.recipientsServed(t, 1); !maps.Equal(got, map[string]int{"soc@host.tld": 1}) || queries.Load() < 2 {
		t.Fatalf("recipients = %v after %d lookups, want one recipient and a lookup for the second session", got, queries.Load())
	}
}

// The sessions of one delivery share the limit for what the server sends.
func TestMailSessionsShareTheAnswerLimit(t *testing.T) {
	const filler = 200 << 10
	var greetings atomic.Int32
	server := startMailServer(t, &mailServer{answers: map[string]func(net.Conn){
		"": func(connection net.Conn) {
			greetings.Add(1)
			_, _ = io.WriteString(connection, strings.Repeat("220-"+strings.Repeat("a", 1020)+"\r\n", filler>>10)+"220 ready\r\n")
		},
		"RCPT TO:<gone@host.tld>": func(connection net.Conn) { _ = connection.Close() },
	}})
	recipients := []string{"soc@host.tld"}
	for range 20 {
		recipients = append(recipients, "gone@host.tld")
	}
	if err := sendFromChild(server.urlTo(append(recipients, "oncall@host.tld")...), "m"); !errors.Is(err, errPartialDelivery) {
		t.Fatalf("send = %v, want a partial delivery", err)
	}
	if most := int32(maxProviderAnswer/filler + 1); greetings.Load() > most {
		t.Fatalf("the server greeted %d sessions, want at most %d", greetings.Load(), most)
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
