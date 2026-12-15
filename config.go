package main

import (
	"bytes"
	"crypto/tls"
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
	HistoryFile   string `yaml:"history_file"`   // SQLite file for long history; default history.db next to data_file
	HistoryDays   int    `yaml:"history_days"`   // days every single result is kept; hourly totals are kept 400 days. Default 14
	DockerSocket  string `yaml:"docker_socket"`  // for Docker container monitors; default /var/run/docker.sock
	TrustProxy    bool   `yaml:"trust_proxy"`    // read client IP / scheme from X-Forwarded-* (only behind a proxy)
	SessionSecret string `yaml:"session_secret"` // optional: generated and kept in data_file when empty
	Concurrency   int    `yaml:"concurrency"`    // most checks running at once; default 32

	// Everything below is only imported into data_file on first start; after that, manage it in /admin.
	Telegram struct {
		Token  string `yaml:"token"`
		ChatID string `yaml:"chat_id"`
	} `yaml:"telegram"`
	Manage            bool          `yaml:"manage"`    // endpoints, external_endpoints, dashboards and notifiers below are the source of truth, reloaded on SIGHUP
	Notifiers         []Notifier    `yaml:"notifiers"` // alert channels (seed, or managed); id defaults to the name
	OIDC              *OIDCConfig   `yaml:"oidc"`      // single sign-on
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
	Groups      []string `yaml:"groups"`     // empty = all groups
	Logo        string   `yaml:"logo"`       // optional https image URL shown next to the title
	Link        string   `yaml:"link"`       // optional homepage linked from the footer
	Tags        []string `yaml:"tags"`       // only monitors with one of these tags; empty = no tag filter
	Subscribe   bool     `yaml:"subscribe"`  // public dashboards: visitors may subscribe to emails
	DailyBars   bool     `yaml:"daily_bars"` // bars show 90 days instead of the last 60 checks
	Domain      string   `yaml:"domain"`     // served at the root of this host name too (custom domain)
	CSS         string   `yaml:"css"`        // extra style sheet
	Footer      string   `yaml:"footer"`     // footer text; [text](https://link), **bold** and *italic* work
	Embed       bool     `yaml:"embed"`      // other sites may show it in a frame
	Lang        string   `yaml:"lang"`       // language for visitors: en, de, fr, es; empty = the browser's
}

type AlertCfg struct {
	FailureThreshold int           `yaml:"failure_threshold"`
	SuccessThreshold int           `yaml:"success_threshold"`
	Remind           time.Duration `yaml:"remind"`      // repeat the DOWN alert this often while down; 0 = once
	Channels         []string      `yaml:"channels"`    // notifier IDs; empty = every channel
	NoResolved       bool          `yaml:"no_resolved"` // don't send "recovered"
	OnDegraded       bool          `yaml:"on_degraded"` // also alert when it stays degraded (slow, expiring) for FailureThreshold checks
	Description      string        `yaml:"description"` // added to DOWN alerts, e.g. a runbook link
}

// validate checks the optional logo (https only, the page's CSP allows no other images) and homepage link.
func (d Dashboard) validate() error {
	if u, err := url.Parse(d.Logo); d.Logo != "" && (err != nil || u.Scheme != "https" || u.Host == "") {
		return fmt.Errorf("logo must be an https:// image URL")
	}
	if u, err := url.Parse(d.Link); d.Link != "" && (err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "") {
		return fmt.Errorf("homepage link must start with http:// or https://")
	}
	switch {
	case d.Domain != "" && !hostRe.MatchString(d.Domain):
		return fmt.Errorf("custom domain must be a host name like status.example.com")
	case len(d.CSS) > 32<<10:
		return fmt.Errorf("custom CSS is limited to 32 KiB")
	case len(d.Footer) > 2000:
		return fmt.Errorf("footer is limited to 2000 characters")
	case !slices.Contains([]string{"", "en", "de", "fr", "es"}, d.Lang):
		return fmt.Errorf("language must be en, de, fr or es")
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
	Invert          bool          `yaml:"invert"`         // up when the check fails ("upside-down" mode)
	RetryInterval   time.Duration `yaml:"retry_interval"` // check this often after a failure, until the alert threshold; 0 = Interval
	Tags            []string      `yaml:"tags"`           // free labels, for filtering lists and dashboards
	Assert          []string      `yaml:"assert"`         // extra rules like "json:status == ok" (see Assertion)
	Degrade         bool          `yaml:"degrade"`        // slow responses and expiring certificates or domains make it degraded, not down
	DomainDays      int           `yaml:"domain_days"`    // warn when the domain registration expires within this many days; 0 = off
	DNSType         string        `yaml:"dns_type"`       // dns: A (default: any address), AAAA, CNAME, MX, NS or TXT
	Resolver        string        `yaml:"resolver"`       // DNS server (host:port) for this monitor; empty = the system's
	IPVersion       int           `yaml:"ip_version"`     // 4 or 6 to force one; 0 = either
	StartTLS        string        `yaml:"starttls"`       // tls: upgrade a plain smtp, imap, pop3 or ftp connection first
	MinUp           int           `yaml:"min_up"`         // group: up while at least this many members are up; 0 = all
	Steps           []Step        `yaml:"steps"`          // multi-step HTTP check; replaces URL
	Proxy           string        `yaml:"proxy"`          // http(s) or socks5 proxy URL for HTTP checks
	ClientCert      string        `yaml:"client_cert"`    // PEM certificate for mutual TLS
	ClientKey       string        `yaml:"client_key"`     // PEM key for mutual TLS
	OAuth           *OAuth        `yaml:"oauth"`          // fetch a bearer token with the client-credentials grant
	Regions         []string      `yaml:"regions"`        // where it is checked from: "local" and probe regions; empty = local
	Quorum          int           `yaml:"quorum"`         // regions that must fail for it to be down; 0 = 1
}

// Step is one request of a multi-step check. ${var} in URL, Headers and Body is replaced by values extracted by earlier steps.
type Step struct {
	Name    string            `yaml:"name"`
	Method  string            `yaml:"method"`
	URL     string            `yaml:"url"`
	Headers string            `yaml:"headers,omitempty"`
	Body    string            `yaml:"body,omitempty"`
	Status  int               `yaml:"status,omitempty"`  // default 200; 1-5 for a class
	Assert  []string          `yaml:"assert,omitempty"`  // rules, as for a monitor
	Extract map[string]string `yaml:"extract,omitempty"` // variable: JSON path, or header:<name>
}

// OAuth is an OAuth 2 client-credentials grant; the token is cached until it expires.
type OAuth struct {
	TokenURL     string `yaml:"token_url"`
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	Scopes       string `yaml:"scopes"` // space separated
}

// kinds are the monitor types, by URL scheme. "http", "steps" and "push" have none.
var kinds = []string{"tcp", "dns", "ping", "tls", "udp", "ssh", "ws", "docker", "redis", "postgres", "mysql", "group"}

func (e EndpointCfg) Kind() string {
	switch {
	case len(e.Steps) > 0:
		return "steps"
	case e.URL == "":
		return "push"
	}
	sch, _, _ := strings.Cut(e.URL, "://")
	switch sch = strings.ToLower(sch); sch {
	case "wss":
		return "ws"
	case "rediss":
		return "redis"
	}
	if slices.Contains(kinds, sch) {
		return sch
	}
	return "http"
}

// Target is what the monitor watches, for display; passwords in the URL are left out.
func (e EndpointCfg) Target() string {
	switch k := e.Kind(); k {
	case "push":
		return "push · heartbeat " + fmtDur(e.Heartbeat)
	case "steps":
		return fmt.Sprintf("%d steps · %s", len(e.Steps), e.Steps[0].URL)
	case "http", "ws":
		if u, err := url.Parse(e.URL); err == nil && u.User != nil {
			u.User = nil
			return u.String()
		}
		return e.URL
	default:
		_, rest, _ := strings.Cut(e.URL, "://")
		if at := strings.LastIndex(rest, "@"); at >= 0 && k != "group" {
			rest = rest[at+1:]
		}
		if k == "group" {
			return "group · " + rest
		}
		return rest
	}
}

// local reports whether this server checks it itself (and not only remote probes).
func (e EndpointCfg) local() bool { return len(e.Regions) == 0 || slices.Contains(e.Regions, "local") }

// host is the name the monitor connects to, for domain expiry and ping; "" when it has none.
func (e EndpointCfg) host() string {
	switch e.Kind() {
	case "push", "group", "docker":
		return ""
	case "steps":
		u, _ := url.Parse(e.Steps[0].URL)
		return u.Hostname()
	}
	u, err := url.Parse(e.URL)
	if err != nil {
		return ""
	}
	return u.Hostname()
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
			if (i == 1) != (e.URL == "" && len(e.Steps) == 0) {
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
	if err := c.OIDC.validate(); err != nil {
		return err
	}
	if c.SessionSecret != "" && len(c.SessionSecret) < 32 {
		return fmt.Errorf("session_secret must be at least 32 chars (or empty to generate one)")
	}
	for i := range c.Notifiers {
		if err := c.Notifiers[i].validate(); err != nil {
			return fmt.Errorf("notifier %q: %w", c.Notifiers[i].Name, err)
		}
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
	var tags []string
	for _, t := range e.Tags {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	if e.Tags = tags; len(tags) > 10 || slices.ContainsFunc(tags, func(t string) bool { return len(t) > 30 || strings.ContainsFunc(t, unicode.IsControl) }) {
		return fmt.Errorf("up to 10 tags of up to 30 characters each")
	}
	if a := e.Alert; a != nil {
		if a.Description = strings.TrimSpace(a.Description); len(a.Description) > 500 {
			return fmt.Errorf("alert description is limited to 500 characters")
		}
		if a.FailureThreshold <= 0 {
			a.FailureThreshold = 3
		}
		if a.SuccessThreshold <= 0 {
			a.SuccessThreshold = 2
		}
	}
	if _, err := parseAssertions(strings.Join(e.Assert, "\n")); err != nil {
		return err
	}
	if e.CertDays < 0 || e.DomainDays < 0 {
		return fmt.Errorf("expiry warnings must be 0 or more days")
	}
	switch {
	case !slices.Contains([]int{0, 4, 6}, e.IPVersion):
		return fmt.Errorf("IP version must be 4, 6 or either")
	case e.Quorum < 0 || e.MinUp < 0:
		return fmt.Errorf("counts can't be negative")
	}
	if e.Resolver = strings.TrimSpace(e.Resolver); e.Resolver != "" {
		if _, _, err := net.SplitHostPort(e.Resolver); err != nil {
			e.Resolver = net.JoinHostPort(strings.Trim(e.Resolver, "[]"), "53")
		}
		if h, _, _ := net.SplitHostPort(e.Resolver); h == "" {
			return fmt.Errorf("DNS server must look like 1.1.1.1 or 1.1.1.1:53")
		}
	}
	for i, r := range e.Regions {
		if e.Regions[i] = strings.TrimSpace(r); !regionRe.MatchString(e.Regions[i]) {
			return fmt.Errorf("region %q may only use a-z, 0-9 and dashes", r)
		}
	}
	switch k := e.Kind(); k {
	case "push":
		if len(e.Token) < 16 {
			return fmt.Errorf("push token is %d chars, need >= 16 (is its env var set in .env?)", len(e.Token))
		}
		if e.Heartbeat < time.Minute {
			return fmt.Errorf("heartbeat must be at least 1m")
		}
		return nil
	case "tcp", "tls", "udp", "ssh", "redis", "postgres", "mysql":
		u, err := url.Parse(e.URL)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("%s target must look like host:port", k)
		}
		if u.Port() == "" {
			def := map[string]string{"tls": "443", "ssh": "22", "redis": "6379", "postgres": "5432", "mysql": "3306"}[k]
			if def == "" {
				return fmt.Errorf("%s target must look like host:port", k)
			}
			u.Host = net.JoinHostPort(u.Hostname(), def)
			e.URL = u.String()
		}
		if k == "udp" && e.Body == "" {
			return fmt.Errorf("UDP needs a payload to send: a silent port can't be told from a closed one")
		}
		if e.StartTLS = strings.ToLower(strings.TrimSpace(e.StartTLS)); k != "tls" {
			e.StartTLS = ""
		} else if !slices.Contains([]string{"", "smtp", "imap", "pop3", "ftp"}, e.StartTLS) {
			return fmt.Errorf("STARTTLS must be smtp, imap, pop3 or ftp")
		}
	case "dns", "ping":
		if u, err := url.Parse(e.URL); err != nil || u.Host == "" || u.Port() != "" || u.User != nil {
			return fmt.Errorf("%s target must be a host name like example.com", k)
		}
		if e.DNSType = strings.ToUpper(strings.TrimSpace(e.DNSType)); k == "ping" {
			e.DNSType = ""
		} else if !slices.Contains([]string{"", "A", "AAAA", "CNAME", "MX", "NS", "TXT"}, e.DNSType) {
			return fmt.Errorf("record type must be A, AAAA, CNAME, MX, NS or TXT")
		}
	case "docker":
		if name := strings.TrimPrefix(e.URL, "docker://"); !containerRe.MatchString(name) {
			return fmt.Errorf("container must be a name or ID like web-1")
		}
	case "group":
		if g := strings.TrimSpace(strings.TrimPrefix(e.URL, "group://")); g == "" {
			return fmt.Errorf("pick the group to watch")
		}
	case "steps":
		if len(e.Steps) > 20 {
			return fmt.Errorf("at most 20 steps")
		}
		known := map[string]bool{} // variables extracted by earlier steps
		for i := range e.Steps {
			st := &e.Steps[i]
			for _, m := range varRe.FindAllStringSubmatch(st.URL+st.Headers+st.Body, -1) {
				if !known[m[1]] {
					return fmt.Errorf("step %d uses ${%s}, but no earlier step extracts it", i+1, m[1])
				}
			}
			c := EndpointCfg{URL: varRe.ReplaceAllString(st.URL, "x"), Method: st.Method, Headers: varRe.ReplaceAllString(st.Headers, "x"), Status: st.Status, Assert: st.Assert}
			if err := c.checkHTTP(); err != nil {
				return fmt.Errorf("step %d (%s): %w", i+1, st.Name, err)
			}
			if _, err := parseAssertions(strings.Join(st.Assert, "\n")); err != nil {
				return fmt.Errorf("step %d (%s): %w", i+1, st.Name, err)
			}
			st.Method, st.Status, st.Name = c.Method, c.Status, cmp(strings.TrimSpace(st.Name), strconv.Itoa(i+1))
			for v, p := range st.Extract {
				if !varName.MatchString(v) {
					return fmt.Errorf("step %d: variable %q may only use letters, digits and _", i+1, v)
				}
				known[v] = true
				if h, ok := strings.CutPrefix(p, "header:"); ok && h != "" {
					continue
				}
				if _, err := splitPath(p); err != nil {
					return fmt.Errorf("step %d: %w", i+1, err)
				}
			}
		}
	default: // http, ws
		if k == "ws" {
			if u, err := url.Parse(e.URL); err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
				return fmt.Errorf("url must start with ws:// or wss://")
			}
			break
		}
		if err := e.checkHTTP(); err != nil {
			return err
		}
	}
	if e.Proxy = strings.TrimSpace(e.Proxy); e.Proxy != "" {
		if u, err := url.Parse(e.Proxy); err != nil || !slices.Contains([]string{"http", "https", "socks5", "socks5h"}, u.Scheme) || u.Host == "" {
			return fmt.Errorf("proxy must look like http://proxy:3128 or socks5://proxy:1080")
		}
	}
	if e.ClientCert = strings.TrimSpace(e.ClientCert); e.ClientCert != "" || strings.TrimSpace(e.ClientKey) != "" {
		if _, err := tls.X509KeyPair([]byte(e.ClientCert), []byte(e.ClientKey)); err != nil {
			return fmt.Errorf("client certificate and key: %v", err)
		}
	}
	if o := e.OAuth; o != nil {
		o.TokenURL, o.ClientID, o.Scopes = strings.TrimSpace(o.TokenURL), strings.TrimSpace(o.ClientID), strings.TrimSpace(o.Scopes)
		if u, err := url.Parse(o.TokenURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || o.ClientID == "" {
			return fmt.Errorf("OAuth needs a token URL (http/https) and a client ID")
		}
	}
	if e.Interval <= 0 {
		e.Interval = time.Minute
	}
	if e.Interval < 5*time.Second {
		return fmt.Errorf("interval must be at least 5s")
	}
	if e.RetryInterval != 0 && (e.RetryInterval < 5*time.Second || e.RetryInterval > e.Interval) {
		return fmt.Errorf("retry interval must be between 5s and the check interval")
	}
	if e.Timeout <= 0 {
		e.Timeout = 10 * time.Second
	}
	return nil
}

// checkHTTP validates and defaults the HTTP request settings.
func (e *EndpointCfg) checkHTTP() error {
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
	return nil
}

var (
	regionRe    = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	containerRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	varRe       = regexp.MustCompile(`\$\{(\w+)\}`)
	varName     = regexp.MustCompile(`^\w{1,64}$`)
)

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
