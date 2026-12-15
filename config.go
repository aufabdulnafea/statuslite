package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen        string `yaml:"listen"`
	DataFile      string `yaml:"data_file"`
	TrustProxy    bool   `yaml:"trust_proxy"`    // read client IP / scheme from X-Forwarded-* (only behind a proxy)
	SessionSecret string `yaml:"session_secret"` // optional: generated and kept in data_file when empty

	// Everything below is only imported into data_file on first start; after that, manage it in /admin.
	Telegram struct {
		Token  string `yaml:"token"`
		ChatID string `yaml:"chat_id"`
	} `yaml:"telegram"`
	Users             []User        `yaml:"users"`
	Dashboards        []Dashboard   `yaml:"dashboards"`
	Endpoints         []EndpointCfg `yaml:"endpoints"`
	ExternalEndpoints []EndpointCfg `yaml:"external_endpoints"`
}

type User struct {
	Name         string   `yaml:"name"`
	PasswordHash string   `yaml:"password_hash"`
	Email        string   `yaml:"email"` // for password resets and security notices
	Admin        bool     `yaml:"-"`
	TOTP         string   `yaml:"-"` // base32 authenticator secret; empty = two-factor off
	TOTPStep     int64    `yaml:"-"` // last code's time step, so each code works only once
	Recovery     []string `yaml:"-"` // sha256 of unused 2FA recovery codes
	Gen          int      `yaml:"-"` // bumped by "log out everywhere": ends every session
}

type Dashboard struct {
	Slug        string   `yaml:"slug"`
	Title       string   `yaml:"title"`
	Description string   `yaml:"description"`
	Public      bool     `yaml:"public"`
	Groups      []string `yaml:"groups"` // empty = all groups
	Logo        string   `yaml:"logo"`   // optional https image URL shown next to the title
	Link        string   `yaml:"link"`   // optional homepage linked from the footer
}

type AlertCfg struct {
	FailureThreshold int           `yaml:"failure_threshold"`
	SuccessThreshold int           `yaml:"success_threshold"`
	Remind           time.Duration `yaml:"remind"`   // repeat the DOWN alert this often while down; 0 = once
	Channels         []string      `yaml:"channels"` // notifier IDs; empty = every channel
}

// validate checks the optional logo (https only, the page's CSP allows no other images) and homepage link.
func (d Dashboard) validate() error {
	if u, err := url.Parse(d.Logo); d.Logo != "" && (err != nil || u.Scheme != "https" || u.Host == "") {
		return fmt.Errorf("logo must be an https:// image URL")
	}
	if u, err := url.Parse(d.Link); d.Link != "" && (err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "") {
		return fmt.Errorf("homepage link must start with http:// or https://")
	}
	return nil
}

// EndpointCfg is one monitor. URL decides the kind: http(s)://… is fetched, tcp://host:port is dialed,
// dns://name is resolved, and no URL means it is pushed to (token + heartbeat).
type EndpointCfg struct {
	ID              string        `yaml:"-"`
	Name            string        `yaml:"name"`
	Group           string        `yaml:"group"`
	URL             string        `yaml:"url"`
	Interval        time.Duration `yaml:"interval"`
	Timeout         time.Duration `yaml:"timeout"`
	Status          int           `yaml:"status"` // exact code, or 1-5 for any code of that class (2 = 2xx)
	MaxResponseTime time.Duration `yaml:"max_response_time"`
	BodyContains    string        `yaml:"body_contains"`
	BodyExcludes    string        `yaml:"body_excludes"` // down when the body contains this
	Method          string        `yaml:"method"`        // default GET
	Headers         string        `yaml:"headers"`       // "Name: value" lines
	Body            string        `yaml:"body"`          // request body
	Insecure        bool          `yaml:"insecure"`      // skip TLS certificate verification
	NoRedirects     bool          `yaml:"no_redirects"`  // judge the first response instead of following redirects
	CertDays        int           `yaml:"cert_days"`     // down when the TLS certificate expires within this many days; 0 = off
	Token           string        `yaml:"token"`
	Heartbeat       time.Duration `yaml:"heartbeat"`
	Alert           *AlertCfg     `yaml:"alert"`
	Paused          bool          `yaml:"-"`
}

func (e EndpointCfg) Kind() string {
	switch {
	case e.URL == "":
		return "push"
	case strings.HasPrefix(e.URL, "tcp://"):
		return "tcp"
	case strings.HasPrefix(e.URL, "dns://"):
		return "dns"
	}
	return "http"
}

// Target is what the monitor watches, for display.
func (e EndpointCfg) Target() string {
	if e.Kind() == "push" {
		return "push · heartbeat " + fmtDur(e.Heartbeat)
	}
	return strings.TrimPrefix(strings.TrimPrefix(e.URL, "tcp://"), "dns://")
}

// statusText shows Status the way the form takes it: "200" or "2xx".
func statusText(n int) string {
	if n > 0 && n < 10 {
		return strconv.Itoa(n) + "xx"
	}
	return strconv.Itoa(n)
}

// statusOK reports whether code satisfies want (an exact code, or a class 1-5).
func statusOK(code, want int) bool {
	if want < 10 {
		return code/100 == want
	}
	return code == want
}

// header parses one "Name: value" line of EndpointCfg.Headers.
func header(line string) (name, value string, ok bool) {
	name, value, ok = strings.Cut(line, ":")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	return name, value, ok && name != "" && !strings.ContainsAny(name, " \t\r") && !strings.ContainsAny(value, "\r\n")
}

// Only ${VAR} is expanded, so literal "$" (e.g. in bcrypt hashes) survives.
var envRef = regexp.MustCompile(`\$\{(\w+)\}`)
var slugRe = regexp.MustCompile(`^[a-z0-9-]+$`)
var userRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{2,32}$`)

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = envRef.ReplaceAllFunc(raw, func(b []byte) []byte { return []byte(os.Getenv(string(b[2 : len(b)-1]))) })
	cfg := &Config{Listen: ":8080", DataFile: "state.json"}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return cfg, cfg.validate()
}

func (c *Config) validate() error {
	keys := map[string]bool{}
	for i, list := range [][]EndpointCfg{c.Endpoints, c.ExternalEndpoints} {
		for j := range list {
			e := &list[j]
			if (i == 1) != (e.URL == "") {
				return fmt.Errorf("endpoint %q: endpoints need a url, external_endpoints must not have one", e.Name)
			}
			if err := e.normalize(); err != nil {
				return fmt.Errorf("endpoint %q: %w", e.Name, err)
			}
			k := key(e.Group, e.Name)
			if keys[k] {
				return fmt.Errorf("duplicate endpoint %q", k)
			}
			keys[k] = true
		}
	}
	for _, u := range c.Users {
		if u.Name == "" {
			return fmt.Errorf("user without name")
		}
		if _, err := bcrypt.Cost([]byte(u.PasswordHash)); err != nil {
			return fmt.Errorf("user %q: password_hash is not a bcrypt hash (or remove users: the first person to register becomes admin)", u.Name)
		}
	}
	if c.SessionSecret != "" && len(c.SessionSecret) < 32 {
		return fmt.Errorf("session_secret must be at least 32 chars (or empty to generate one)")
	}
	slugs := map[string]bool{}
	for _, d := range c.Dashboards {
		if !slugRe.MatchString(d.Slug) || slugs[d.Slug] {
			return fmt.Errorf("dashboard slug %q must be unique and match [a-z0-9-]+", d.Slug)
		}
		slugs[d.Slug] = true
		if err := d.validate(); err != nil {
			return fmt.Errorf("dashboard %q: %w", d.Slug, err)
		}
	}
	return nil
}

// normalize checks one monitor and fills in defaults. Used for config and admin forms alike.
func (e *EndpointCfg) normalize() error {
	e.Name, e.Group = strings.TrimSpace(e.Name), strings.TrimSpace(e.Group)
	switch {
	case e.Name == "":
		return fmt.Errorf("name is required")
	case e.Group == "":
		return fmt.Errorf("group is required")
	case strings.ContainsFunc(e.Name+e.Group, unicode.IsControl):
		return fmt.Errorf("name and group may not contain control characters")
	}
	if a := e.Alert; a != nil {
		if a.FailureThreshold <= 0 {
			a.FailureThreshold = 3
		}
		if a.SuccessThreshold <= 0 {
			a.SuccessThreshold = 2
		}
	}
	switch e.Kind() {
	case "push":
		if len(e.Token) < 16 {
			return fmt.Errorf("push token is %d chars, need >= 16 (is its env var set in .env?)", len(e.Token))
		}
		if e.Heartbeat < time.Minute {
			return fmt.Errorf("heartbeat must be at least 1m")
		}
		return nil
	case "tcp":
		u, err := url.Parse(e.URL)
		if err != nil {
			return fmt.Errorf("tcp target must look like host:port")
		}
		if _, port, err := net.SplitHostPort(u.Host); err != nil || port == "" {
			return fmt.Errorf("tcp target must look like host:port")
		}
	case "dns":
		if u, err := url.Parse(e.URL); err != nil || u.Host == "" || strings.Contains(u.Host, ":") {
			return fmt.Errorf("dns target must be a host name like example.com")
		}
	default:
		if u, err := url.Parse(e.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("url must start with http:// or https://")
		}
		if e.Status == 0 {
			e.Status = 200
		}
		if e.Status < 0 || e.Status > 5 && e.Status < 100 || e.Status > 599 {
			return fmt.Errorf("expected status must be a code like 200, or a class like 2xx")
		}
		e.Method = strings.ToUpper(strings.TrimSpace(e.Method))
		if e.Method == "" {
			e.Method = http.MethodGet
		}
		if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, e.Method) {
			return fmt.Errorf("method %q is not supported", e.Method)
		}
		for l := range strings.Lines(e.Headers) {
			if strings.TrimSpace(l) == "" {
				continue
			}
			if _, _, ok := header(l); !ok {
				return fmt.Errorf("header %q must look like Name: value", strings.TrimSpace(l))
			}
		}
		if e.CertDays < 0 {
			return fmt.Errorf("certificate warning must be 0 or more days")
		}
	}
	if e.Interval <= 0 {
		e.Interval = time.Minute
	}
	if e.Interval < 5*time.Second {
		return fmt.Errorf("interval must be at least 5s")
	}
	if e.Timeout <= 0 {
		e.Timeout = 10 * time.Second
	}
	return nil
}

// key matches Gatus' endpoint key format, so existing push scripts keep working.
func key(group, name string) string {
	r := strings.NewReplacer(" ", "-", "/", "-", "_", "-", ",", "-", ".", "-", "#", "-")
	return r.Replace(strings.ToLower(group)) + "_" + r.Replace(strings.ToLower(name))
}

// fmtDur prints 1m instead of 1m0s.
// ago is a short age like "just now", "5m ago" or "3d ago".
func ago(t time.Time) string {
	switch d := time.Since(t); {
	case d < time.Minute:
		return "just now"
	case d < 48*time.Hour:
		return fmtDur(d.Truncate(time.Minute)) + " ago"
	default:
		return strconv.Itoa(int(d.Hours()/24)) + "d ago"
	}
}

func fmtDur(d time.Duration) string {
	if d == 0 {
		return ""
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}
