package notify

import (
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	netsmtp "net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/containrrr/shoutrrr/pkg/services/smtp"
)

// mailQuitTimeout is how long a mail server gets to answer QUIT.
const mailQuitTimeout = 2 * time.Second

// sendMail sends an alert to the recipients of an SMTP destination. It does
// what Shoutrrr's SMTP service does with the same URL, with two differences.
// That service offers no way to limit what it reads, so EdgeWatch has its own
// session on a connection that has the limit. And it stops at the first
// recipient that the server refuses, while EdgeWatch goes on with the others:
// the recorder learns who has received the alert, and the error is that of the
// first recipient that has not.
//
// A session that the server ends is not a refusal. The recipients that follow
// get a new one, also when the server allows only some messages in a session.
func sendMail(rawURL, message string, recorder *sendRecorder) error {
	config, err := mailConfig(rawURL)
	if err != nil {
		return err
	}
	var failure error
	var session *mailSession
	defer func() { session.close() }()
	unread := maxProviderAnswer
	for index := 0; index < len(config.ToAddresses); {
		if session == nil {
			if session, err = openMailSession(config, &unread); err != nil {
				failure = firstError(failure, err)
				break
			}
		}
		started, err := session.send(config, config.ToAddresses[index], message)
		if err == nil {
			recorder.acceptRecipient()
			index++
			continue
		}
		refused := isMailReply(err)
		// The server ended the session before it had this message, so the
		// message gets a new session. Only a new session's failure counts.
		again := !refused && !started && session.served > 1
		if !refused || session.client.Reset() != nil {
			session.close()
			session = nil
		}
		if again {
			continue
		}
		failure = firstError(failure, fmt.Errorf("send to a recipient: %w", err))
		index++
	}
	if failure == nil {
		recorder.accept()
	}
	if session != nil {
		// What the server has accepted, it has. Nothing that follows changes
		// the outcome.
		session.quit()
	}
	return failure
}

func firstError(first, next error) error {
	if first != nil {
		return first
	}
	return next
}

// isMailReply reports whether err is a mail server's refusal, after which its
// session goes on. With 421 a server says that it ends the session.
func isMailReply(err error) bool {
	var reply *textproto.Error
	return errors.As(err, &reply) && reply.Code != 421
}

// mailSession is a session with a mail server that is ready for messages.
type mailSession struct {
	connection net.Conn
	client     *netsmtp.Client
	// served counts the recipients that the session was used for.
	served int
}

// openMailSession connects to the server and logs in. unread is how much the
// server may still send during this delivery.
func openMailSession(config *smtp.Config, unread *int) (session *mailSession, err error) {
	// The destination policy checks the addresses that this looks up through
	// the default resolver.
	dialed, err := net.Dial("tcp", net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port))))
	if err != nil {
		return nil, fmt.Errorf("connect to the mail server: %w", err)
	}
	defer func() {
		if err != nil {
			_ = dialed.Close()
		}
	}()
	var connection net.Conn = &limitedConn{Conn: dialed, left: unread}
	implicitTLS := config.Encryption == smtp.EncMethods.ImplicitTLS ||
		config.Encryption == smtp.EncMethods.Auto && config.Port == smtp.ImplicitTLSPort
	if implicitTLS {
		// net/smtp recognizes the encrypted connection by its type.
		connection = tls.Client(connection, &tls.Config{ServerName: config.Host})
	}
	client, err := netsmtp.NewClient(connection, config.Host)
	if err != nil {
		return nil, fmt.Errorf("read the greeting of the mail server: %w", err)
	}
	if err := client.Hello(mailClientHost(config.ClientHost)); err != nil {
		return nil, fmt.Errorf("greet the mail server: %w", err)
	}
	if supported, _ := client.Extension("STARTTLS"); supported && config.UseStartTLS && !implicitTLS {
		if err := client.StartTLS(&tls.Config{ServerName: config.Host}); err != nil {
			return nil, fmt.Errorf("start TLS with the mail server: %w", err)
		}
	}
	if auth := mailAuth(config); auth != nil {
		if err := client.Auth(auth); err != nil {
			return nil, fmt.Errorf("log in to the mail server: %w", err)
		}
	}
	return &mailSession{connection: dialed, client: client}, nil
}

// send sends the message to one recipient. started reports whether the server
// was ready for the message, so that it may have accepted one whose outcome is
// an error.
func (s *mailSession) send(config *smtp.Config, recipient, message string) (started bool, err error) {
	s.served++
	if err := s.client.Mail(config.FromAddress); err != nil {
		return false, err
	}
	if err := s.client.Rcpt(recipient); err != nil {
		return false, err
	}
	data, err := s.client.Data()
	if err != nil {
		return false, err
	}
	if err := writeMail(data, config, recipient, message); err != nil {
		return true, err
	}
	return true, data.Close()
}

// quit ends the session. The server gets mailQuitTimeout to answer.
func (s *mailSession) quit() {
	_ = s.connection.SetDeadline(time.Now().Add(mailQuitTimeout))
	_ = s.client.Quit()
}

func (s *mailSession) close() {
	if s != nil {
		_ = s.connection.Close()
	}
}

// mailConfig reads the settings of an SMTP destination, with the defaults of
// Shoutrrr's SMTP service.
func mailConfig(rawURL string) (*smtp.Config, error) {
	destination, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	config := &smtp.Config{
		Port:        25,
		Auth:        smtp.AuthTypes.Unknown,
		Encryption:  smtp.EncMethods.Auto,
		UseStartTLS: true,
		ClientHost:  "localhost",
	}
	if err := config.SetURL(destination); err != nil {
		return nil, err
	}
	config.FixEmailTags()
	config.Subject = notificationTitle
	if config.Auth == smtp.AuthTypes.Unknown {
		config.Auth = smtp.AuthTypes.None
		if config.Username != "" {
			config.Auth = smtp.AuthTypes.Plain
		}
	}
	return config, nil
}

func mailAuth(config *smtp.Config) netsmtp.Auth {
	switch config.Auth {
	case smtp.AuthTypes.Plain:
		return netsmtp.PlainAuth("", config.Username, config.Password, config.Host)
	case smtp.AuthTypes.CRAMMD5:
		return netsmtp.CRAMMD5Auth(config.Username, config.Password)
	case smtp.AuthTypes.OAuth2:
		return smtp.OAuth2Auth(config.Username, config.Password)
	}
	return nil
}

func mailClientHost(configured string) string {
	if configured != "auto" {
		return configured
	}
	if hostname, err := os.Hostname(); err == nil {
		return hostname
	}
	return "localhost"
}

const (
	mailPlain = `text/plain; charset="UTF-8"`
	mailHTML  = `text/html; charset="UTF-8"`
)

// writeMail writes a message with its headers. The client turns the line
// endings into those of SMTP.
func writeMail(w io.Writer, config *smtp.Config, recipient, message string) error {
	contentType, body := mailPlain, message
	if config.UseHTML {
		boundary := rand.Text()
		contentType = "multipart/alternative; boundary=" + boundary
		body = fmt.Sprintf("\n\n--%[1]s\nContent-Type: %[2]s\n\n%[4]s\n\n--%[1]s\nContent-Type: %[3]s\n\n%[4]s\n\n--%[1]s--",
			boundary, mailPlain, mailHTML, message)
	}
	_, err := fmt.Fprintf(w, "Subject: %s\nDate: %s\nTo: %s\nFrom: %s <%s>\nMIME-version: 1.0\nContent-Type: %s\n\n%s",
		config.Subject, time.Now().Format(time.RFC1123Z), recipient, config.FromName, config.FromAddress, contentType, body)
	return err
}
