package main

import (
	"bytes"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	texttemplate "text/template"
	"time"
)

// SMTP is the outgoing mail server, set under Manage → Settings.
type SMTP struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	User string `json:"user"`
	Pass string `json:"pass"`
	From string `json:"from"` // "Upbeat <alerts@example.com>"
}

//go:embed email.html
var emailHTML string

var (
	mailHTML = template.Must(template.New("").Parse(emailHTML))
	mailText = texttemplate.Must(texttemplate.New("").Parse(`{{.Heading}}
{{range .Lines}}
{{.}}
{{end}}{{range .Facts}}
{{index . 0}}: {{index . 1}}{{end}}
{{if .Link}}
{{.Button}}: {{.Link}}
{{end}}{{if .Note}}
{{.Note}}
{{end}}
--
{{.Site}}{{if .SiteURL}} · {{.SiteURL}}{{end}}
`))
)

// email is one message; the same fields fill the HTML and the plain-text part.
type email struct {
	Site, SiteURL      string // filled in by mail()
	Subject, Preheader string
	Badge, Heading     string
	Lines              []string
	Facts              [][2]string // label, value
	Button, Link       string
	Note               string
	Tone               string // "ok", "fail", "warn" or "" for the accent color
	Unsubscribe        string // absolute one-click unsubscribe URL, for status page subscribers
}

// Color and Tint are the tone's strong and pale shades, matching the web UI.
func (e email) Color() string {
	return map[string]string{"ok": "#16a34a", "fail": "#dc2626", "warn": "#d97706", "": "#4f46e5"}[e.Tone]
}

func (e email) Tint() string {
	return map[string]string{"ok": "#e8f7ee", "fail": "#fdeceb", "warn": "#fdf3e2", "": "#eef0ff"}[e.Tone]
}

func (e email) Initial() string { return strings.ToUpper(string([]rune(e.Site + "U")[0])) }

func (s SMTP) validate() error {
	if s.Host == "" {
		return nil // email off
	}
	if strings.ContainsAny(s.Host, " /:") {
		return errors.New("SMTP host is a name like smtp.example.com, without port or scheme")
	}
	if s.Port < 1 || s.Port > 65535 {
		return errors.New("SMTP port must be 1–65535 (usually 587, or 465 for implicit TLS)")
	}
	if _, err := mail.ParseAddress(s.From); err != nil {
		return errors.New(`sender must be an email address like alerts@example.com or "Upbeat <alerts@example.com>"`)
	}
	return nil
}

// parseEmail returns the bare address, or an error for anything that isn't one.
func parseEmail(v string) (string, error) {
	if strings.TrimSpace(v) == "" {
		return "", errors.New("Enter an email address.")
	}
	a, err := mail.ParseAddress(strings.TrimSpace(v))
	if err != nil {
		return "", fmt.Errorf("%q is not an email address", v)
	}
	return a.Address, nil
}

// mailReady says whether emails can be sent and carry working links.
func (m *Monitor) mailReady() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings.SMTP.Host != "" && m.settings.URL != ""
}

// mail renders e and sends it to one address. mu must not be held.
func (m *Monitor) mail(to string, e email) error {
	m.mu.Lock()
	c := m.settings.SMTP
	e.Site, e.SiteURL = m.settings.Title, m.settings.URL
	m.mu.Unlock()
	if strings.HasPrefix(e.Link, "/") { // links are made absolute here, from the configured address only (never the request's Host)
		e.Link = map[bool]string{true: e.SiteURL + e.Link}[e.SiteURL != ""]
	}
	if c.Host == "" {
		return errors.New("email is not set up (Manage → Settings)")
	}
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return err
	}
	rcpt, err := parseEmail(to)
	if err != nil {
		return err
	}
	var html, text bytes.Buffer
	if err := mailHTML.Execute(&html, e); err != nil {
		return err
	}
	if err := mailText.Execute(&text, e); err != nil {
		return err
	}
	var msg bytes.Buffer
	mw := multipart.NewWriter(&msg)
	_, domain, _ := strings.Cut(from.Address, "@")
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\n",
		from, (&mail.Address{Address: rcpt}), mime.QEncoding.Encode("utf-8", e.Subject), time.Now().Format(time.RFC1123Z), newToken(), domain)
	if e.Unsubscribe != "" && !strings.ContainsAny(e.Unsubscribe, "\r\n<>") { // RFC 8058 one-click unsubscribe
		fmt.Fprintf(&msg, "List-Unsubscribe: <%s>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n", e.Unsubscribe)
	}
	fmt.Fprintf(&msg, "Content-Type: multipart/alternative; boundary=%s\r\n\r\n", mw.Boundary())
	for _, p := range []struct {
		ctype string
		body  []byte
	}{{"text/plain", text.Bytes()}, {"text/html", html.Bytes()}} {
		w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {p.ctype + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		if err != nil {
			return err
		}
		qp := quotedprintable.NewWriter(w)
		qp.Write(p.body)
		qp.Close()
	}
	mw.Close()
	return smtpSend(c, from.Address, rcpt, msg.Bytes())
}

// smtpSend delivers over implicit TLS on port 465, else STARTTLS when offered.
// net/smtp refuses to send the password over an unencrypted connection (except to localhost).
func smtpSend(c SMTP, from, to string, msg []byte) error {
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	d := &net.Dialer{Timeout: 10 * time.Second}
	tc := &tls.Config{ServerName: c.Host}
	var conn net.Conn
	var err error
	if c.Port == 465 {
		conn, err = tls.DialWithDialer(d, "tcp", addr, tc)
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if ok, _ := cl.Extension("STARTTLS"); ok && c.Port != 465 {
		if err := cl.StartTLS(tc); err != nil {
			return err
		}
	}
	if c.User != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.User, c.Pass, c.Host)); err != nil {
			return err
		}
	}
	if err := cl.Mail(from); err != nil {
		return err
	}
	if err := cl.Rcpt(to); err != nil {
		return err
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

// alertEmail is a monitor going down or recovering, or a channel test.
func alertEmail(ev Event) email {
	at := time.Now().UTC().Format("Mon 2 Jan 2006, 15:04 UTC")
	switch {
	case ev.Test:
		return email{Subject: "Test alert: this channel works", Preheader: "Monitor alerts will arrive at this address.", Badge: "Test",
			Heading: "Email alerts are working", Tone: "ok",
			Lines:  []string{"This is a test from your monitoring. When a monitor goes down or recovers, an email like this arrives here."},
			Button: "Open dashboards", Link: "/"}
	case ev.Down:
		return email{Subject: "🔴 " + ev.Title(), Preheader: ev.Error, Badge: "Down", Tone: "fail",
			Heading: ev.Name + " is down",
			Lines:   []string{"A monitor failed its checks and an alert was raised. You'll get another email when it recovers."},
			Facts:   [][2]string{{"Monitor", ev.Name}, {"Group", ev.Group}, {"Error", ev.Error}, {"Detected", at}},
			Button:  "View status", Link: "/"}
	case ev.Degraded:
		return email{Subject: "🟠 " + ev.Title(), Preheader: ev.Error, Badge: "Degraded", Tone: "warn",
			Heading: ev.Name + " is degraded",
			Lines:   []string{"The monitor still passes, but it is slow or something expires soon."},
			Facts:   [][2]string{{"Monitor", ev.Name}, {"Group", ev.Group}, {"Why", ev.Error}, {"Detected", at}},
			Button:  "View status", Link: "/"}
	}
	if ev.Note != "" && !ev.Down {
		return email{Subject: "🟢 " + ev.Title(), Preheader: ev.Title(), Badge: "Closed", Tone: "ok", Heading: ev.Title(),
			Lines: []string{"The alert is closed."}, Facts: [][2]string{{"Monitor", ev.Name}, {"Group", ev.Group}, {"When", at}}, Button: "View status", Link: "/"}
	}
	return email{Subject: "🟢 " + ev.Title(), Preheader: ev.Name + " is responding normally again.", Badge: "Recovered", Tone: "ok",
		Heading: ev.Name + " has recovered",
		Lines:   []string{"The monitor is passing its checks again. No action is needed."},
		Facts:   [][2]string{{"Monitor", ev.Name}, {"Group", ev.Group}, {"Recovered", at}},
		Button:  "View status", Link: "/"}
}

// noticeEmail tells a user about a change to their account's security.
func noticeEmail(subject, heading, line string) email {
	return email{Subject: subject, Preheader: line, Badge: "Security", Heading: heading,
		Lines:  []string{line, "If this was you, there is nothing to do. If it wasn't, change your password right away and tell your administrator."},
		Facts:  [][2]string{{"When", time.Now().UTC().Format("Mon 2 Jan 2006, 15:04 UTC")}},
		Button: "Review your account", Link: "/account"}
}

func resetEmail(name, link string) email {
	return email{Subject: "Reset your password", Preheader: "Choose a new password with this link. It works for one hour.",
		Heading: "Reset your password",
		Lines:   []string{"Hi " + name + ", we got a request to reset the password for your account. Choose a new one with the button below."},
		Button:  "Choose a new password", Link: link,
		Note: "The link works once and expires in 1 hour. If you didn't ask for this, ignore this email: your password stays the same. " +
			"If you use two-factor authentication, you'll still need your code to log in."}
}

func testEmail() email {
	return email{Subject: "Your mail server is set up", Preheader: "Password resets, security notices and email alerts can be sent now.",
		Badge: "Connected", Tone: "ok", Heading: "Email is working",
		Lines:  []string{"This test came through your SMTP server. From now on this site can email password reset links, security notices, and monitor alerts to any Email channel."},
		Button: "Open settings", Link: "/admin/settings"}
}

// siteURL checks the public address used in email links.
func siteURL(v string) (string, error) {
	v = strings.TrimRight(strings.TrimSpace(v), "/")
	if v == "" {
		return "", nil
	}
	if u, err := url.Parse(v); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" {
		return "", errors.New("site address must look like https://status.example.com")
	}
	return v, nil
}
