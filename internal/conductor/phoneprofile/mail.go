package phoneprofile

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
)

// MailSettings is the mail server the conductor sends through. The password
// is among the conductor's secrets.
type MailSettings struct {
	Host string `json:"host"`
	// Port 465 means TLS from the start; on other ports STARTTLS is required.
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	From     string `json:"from"`
}

// LocalMail is the company's own mail server.
type LocalMail struct {
	Settings MailSettings
	Password string
	// Address is the server's IP address, since the conductor's own DNS may
	// not know the company's names.
	Address string
	TLS     *tls.Config
}

func (m MailSettings) validate() error {
	if m.Host == "" || strings.ContainsAny(m.Host, " /:@\r\n") {
		return errors.New("enter the mail server's name, for example smtp.example.com")
	}
	if m.Port < 1 || m.Port > 65535 {
		return errors.New("enter the mail server's port, usually 587 or 465")
	}
	if _, err := bareAddress(m.From); err != nil {
		return fmt.Errorf("the sender: %w", err)
	}
	return nil
}

// bareAddress accepts only an address, without a name.
func bareAddress(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s {
		return "", fmt.Errorf("%q is not an email address", s)
	}
	return s, nil
}

type message struct {
	FromName, To, Subject, Text string
	Files                       []File
}

const mailTimeout = time.Minute

// send sends the message. The files hold a VPN key, so the connection to the
// mail server must be encrypted and its certificate valid. addr is the address
// to connect to when it is not the one the server's name has in the DNS.
func send(ctx context.Context, s MailSettings, addr, password string, tc *tls.Config, m message) error {
	body, err := m.build(s.From, time.Now())
	if err != nil {
		return err
	}
	if tc == nil {
		tc = &tls.Config{}
	}
	tc = tc.Clone()
	tc.ServerName, tc.MinVersion = s.Host, tls.VersionTLS12

	ctx, cancel := context.WithTimeout(ctx, mailTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(cmp.Or(addr, s.Host), strconv.Itoa(s.Port)))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if s.Port == 465 {
		conn = tls.Client(conn, tc)
	}
	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		return err
	}
	if _, domain, ok := strings.Cut(s.From, "@"); ok {
		if err := c.Hello(domain); err != nil {
			return err
		}
	}
	if s.Port != 465 {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the mail server does not offer encryption (STARTTLS)")
		}
		if err := c.StartTLS(tc); err != nil {
			return err
		}
	}
	if s.Username != "" {
		_, mechs := c.Extension("AUTH")
		if err := c.Auth(chooseAuth(mechs, s, password)); err != nil {
			return fmt.Errorf("the mail server refused the sign-in: %w", err)
		}
	}
	if err := c.Mail(s.From); err != nil {
		return err
	}
	if err := c.Rcpt(m.To); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// The mail is accepted; an error when hanging up does not change that.
	_ = c.Quit()
	return nil
}

func chooseAuth(mechs string, s MailSettings, password string) smtp.Auth {
	f := strings.Fields(strings.ToUpper(mechs))
	if !slices.Contains(f, "PLAIN") && slices.Contains(f, "LOGIN") {
		return &loginAuth{s.Username, password}
	}
	return smtp.PlainAuth("", s.Username, password, s.Host)
}

// loginAuth is AUTH LOGIN, the only password sign-in some servers have.
type loginAuth struct{ username, password string }

func (a *loginAuth) Start(si *smtp.ServerInfo) (string, []byte, error) {
	if !si.TLS {
		return "", nil, errors.New("the connection is not encrypted")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(prompt []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSuffix(string(prompt), ":")) {
	case "username", "user name":
		return []byte(a.username), nil
	case "password":
		return []byte(a.password), nil
	}
	return nil, fmt.Errorf("unexpected question %q", prompt)
}

func (m message) build(from string, now time.Time) ([]byte, error) {
	if _, err := bareAddress(m.To); err != nil {
		return nil, err
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id) // does not fail
	_, domain, _ := strings.Cut(from, "@")
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for _, h := range [][2]string{
		{"From", (&mail.Address{Name: m.FromName, Address: from}).String()},
		{"To", (&mail.Address{Address: m.To}).String()},
		{"Subject", mime.QEncoding.Encode("utf-8", m.Subject)},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", "<" + hex.EncodeToString(id) + "@" + domain + ">"},
		{"MIME-Version", "1.0"},
		{"Content-Type", `multipart/mixed; boundary="` + mw.Boundary() + `"`},
	} {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	b.WriteString("\r\n")
	w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
	if err != nil {
		return nil, err
	}
	qp := quotedprintable.NewWriter(w)
	if _, err := qp.Write([]byte(strings.ReplaceAll(m.Text, "\n", "\r\n"))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	for _, f := range m.Files {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {mime.FormatMediaType(f.Type, map[string]string{"name": f.Name})},
			"Content-Disposition":       {mime.FormatMediaType("attachment", map[string]string{"filename": f.Name})},
			"Content-Transfer-Encoding": {"base64"}})
		if err != nil {
			return nil, err
		}
		enc := base64.StdEncoding.EncodeToString(f.Data)
		for len(enc) > 0 {
			n := min(76, len(enc))
			if _, err := fmt.Fprintf(w, "%s\r\n", enc[:n]); err != nil {
				return nil, err
			}
			enc = enc[n:]
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
