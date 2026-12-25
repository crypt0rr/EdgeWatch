package notify

import (
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	netsmtp "net/smtp"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/containrrr/shoutrrr/pkg/services/smtp"
)

// mailQuitTimeout is how long a mail server gets to answer QUIT.
const mailQuitTimeout = 2 * time.Second

// sendMail sends an alert to the recipients of an SMTP destination, and calls
// accepted when the server has accepted it for all of them. It does what
// Shoutrrr's SMTP service does with the same URL. That service offers no way
// to limit what it reads, so EdgeWatch has its own session on a connection
// that has the limit.
func sendMail(rawURL, message string, accepted func()) error {
	config, err := mailConfig(rawURL)
	if err != nil {
		return err
	}
	// The destination policy checks the addresses that this looks up through
	// the default resolver.
	dialed, err := net.Dial("tcp", net.JoinHostPort(config.Host, strconv.Itoa(int(config.Port))))
	if err != nil {
		return fmt.Errorf("connect to the mail server: %w", err)
	}
	defer dialed.Close()
	var connection net.Conn = &limitedConn{Conn: dialed}
	implicitTLS := config.Encryption == smtp.EncMethods.ImplicitTLS ||
		config.Encryption == smtp.EncMethods.Auto && config.Port == smtp.ImplicitTLSPort
	if implicitTLS {
		// net/smtp recognizes the encrypted connection by its type.
		connection = tls.Client(connection, &tls.Config{ServerName: config.Host})
	}
	client, err := netsmtp.NewClient(connection, config.Host)
	if err != nil {
		return fmt.Errorf("read the greeting of the mail server: %w", err)
	}
	if err := client.Hello(mailClientHost(config.ClientHost)); err != nil {
		return fmt.Errorf("greet the mail server: %w", err)
	}
	if supported, _ := client.Extension("STARTTLS"); supported && config.UseStartTLS && !implicitTLS {
		if err := client.StartTLS(&tls.Config{ServerName: config.Host}); err != nil {
			return fmt.Errorf("start TLS with the mail server: %w", err)
		}
	}
	if auth := mailAuth(config); auth != nil {
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("log in to the mail server: %w", err)
		}
	}
	for _, recipient := range config.ToAddresses {
		if err := sendMailTo(client, config, recipient, message); err != nil {
			return fmt.Errorf("send to a recipient: %w", err)
		}
	}
	accepted()
	// The server has the message, so nothing that follows changes the outcome.
	_ = dialed.SetDeadline(time.Now().Add(mailQuitTimeout))
	_ = client.Quit()
	return nil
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

func sendMailTo(client *netsmtp.Client, config *smtp.Config, recipient, message string) error {
	if err := client.Mail(config.FromAddress); err != nil {
		return err
	}
	if err := client.Rcpt(recipient); err != nil {
		return err
	}
	data, err := client.Data()
	if err != nil {
		return err
	}
	if err := writeMail(data, config, recipient, message); err != nil {
		return err
	}
	return data.Close()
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
