package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"hash/fnv"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

//go:embed ui.html
var uiHTML string

// htmx and the Alpine CSP build (no eval, so the strict CSP holds), vendored with app.js (compiled from web/app.ts).
//
//go:embed static
var staticFS embed.FS

const sessionTTL = 7 * 24 * time.Hour

// Compared against when the user is unknown, so timing doesn't reveal valid usernames.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-password"), bcryptCost)

var bcryptCost = 12

type server struct {
	cfg    *Config
	m      *Monitor
	secret []byte
	tmpl   *template.Template
	lim    limiter
	subLim limiter     // status page subscriptions per IP
	oidc   *oidcClient // nil without single sign-on
}

type dashView struct {
	Dashboard
	Summary summary
}

type page struct {
	Site, Title, Error, Flash, Next string
	OIDC                            string // single sign-on button label; empty = off
	User                            *User
	Setup, CanRegister, MailReady   bool
	Token                           string       // signed token carried by the 2FA and reset forms
	TOTPSecret                      string       // shown while turning on two-factor
	TOTPQR                          template.URL // the same secret as a QR code
	Refresh                         int          // seconds between auto-reloads; 0 = off
	Path                            string
	Back                            string // local page to return to after an admin action
	Dashboards                      []dashView
	Groups                          []groupView
	Summary                         summary
	Description                     string
	Updated                         string

	// admin
	Section    string
	Form       bool
	Monitors   []groupView
	Mon        EndpointCfg
	Kind       string
	PushURL    string
	Dash       Dashboard
	OrigSlug   string
	AllGroups  []string
	Notifiers  []Notifier
	Notif      Notifier
	NotifTypes []notifType
	Users      []User
	Settings   Settings
	Managed    bool // the config file owns monitors, dashboards and channels
	Notice     Notice
	Notices    []noticeView // a dashboard's notices, or every notice in Manage
	Tokens     []APIToken
	NewToken   string // shown once, right after it is made
	Audit      []Audit
	Codes      []string // 2FA recovery codes, shown once
	Base       string   // scheme://host, for copyable URLs

	// public pages
	Lang    string       // en, de, fr or es
	Mon2    *monitorView // the monitor page
	Report  []reportRow
	Months  []string
	Month   string
	Embed   bool   // shown in a frame: no header or footer
	Live    string // server-sent events URL that signals changes
	SubMsg  string // result of a subscription request
	CSSV    string // version of the dashboard's style sheet, for caching
	Changes []outage
	Query   string // audit log filter
}

func newServer(cfg *Config, m *Monitor) http.Handler {
	secret := cfg.SessionSecret
	if secret == "" {
		m.edit(func() error {
			if m.settings.SessionSecret == "" {
				m.settings.SessionSecret = newToken()
			}
			secret = m.settings.SessionSecret
			return nil
		})
	}
	funcs := template.FuncMap{"dur": fmtDur, "has": slices.Contains[[]string], "prefix": strings.HasPrefix, "ago": ago,
		"secs": func(n int) string { return fmtDur(time.Duration(n) * time.Second) }, "key": key, "status": statusText,
		"list":  func(v ...string) []string { return v },
		"t":     tr,
		"split": strings.Split,
		"join":  strings.Join,
		"addr":  func(u string) string { _, rest, _ := strings.Cut(u, "://"); return rest },
		"yaml": func(v any) string {
			b, err := yaml.Marshal(v)
			if err != nil {
				return ""
			}
			return string(b)
		},
		"tf":       trf,
		"markdown": markdown,
		"hue":      func(tag string) int { h := fnv.New32a(); h.Write([]byte(tag)); return int(h.Sum32() % 360) },
		"dtin": func(t time.Time, tz string) string {
			if t.IsZero() {
				return ""
			}
			return t.In(Notice{TZ: tz}.loc()).Format(dateInput)
		},
		"hasDay": func(days []time.Weekday, d int) bool { return slices.Contains(days, time.Weekday(d)) }}
	s := &server{cfg: cfg, m: m, secret: []byte(secret), tmpl: template.Must(template.New("").Funcs(funcs).Parse(uiHTML)),
		lim: limiter{m: map[string]*attempts{}}, subLim: limiter{m: map[string]*attempts{}}}
	if cfg.OIDC != nil {
		s.oidc = &oidcClient{cfg: cfg.OIDC}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.HandleFunc("GET /d/{slug}", s.dashboard)
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if s.noUsers() {
			http.Redirect(w, r, "/register", http.StatusSeeOther)
			return
		}
		s.render(w, r, http.StatusOK, "login", page{Title: "Log in", Next: safeNext(r.URL.Query().Get("next"))})
	})
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /register", s.register)
	mux.HandleFunc("POST /register", s.register)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /forgot", s.forgot)
	mux.HandleFunc("POST /forgot", s.forgot)
	mux.HandleFunc("GET /reset", s.reset)
	mux.HandleFunc("POST /reset", s.reset)
	mux.HandleFunc("GET /account", s.account)
	mux.HandleFunc("POST /account", s.account)
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/monitors", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /admin/{section}", s.admin)
	mux.HandleFunc("POST /admin/{section}", s.admin)
	mux.HandleFunc("POST /api/v1/endpoints/{key}/external", s.push)
	mux.HandleFunc("GET /api/v1/endpoints/{key}/external", s.push) // for tools that can only GET
	mux.HandleFunc("POST /api/v1/endpoints/{key}/{op}", s.push)    // op "start": the job began
	mux.HandleFunc("GET /api/v1/endpoints/{key}/{op}", s.push)
	mux.HandleFunc("GET /api/v1/config", s.config)
	mux.HandleFunc("PUT /api/v1/config", s.config)
	mux.HandleFunc("GET /api/v1/status/{slug}", s.status)
	mux.HandleFunc("GET /d/{slug}/feed.xml", s.feed)
	mux.HandleFunc("GET /badge/{key}", s.badge)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /m/{key}", s.monitor)
	mux.HandleFunc("GET /d/{slug}/events", s.live)
	mux.HandleFunc("GET /d/{slug}/report", s.report)
	mux.HandleFunc("GET /d/{slug}/style.css", s.dashCSS)
	mux.HandleFunc("GET /d/{slug}/subscribe", s.subscribe)
	mux.HandleFunc("POST /d/{slug}/subscribe", s.subscribe)
	mux.HandleFunc("GET /unsubscribe", s.unsubscribe)
	mux.HandleFunc("POST /unsubscribe", s.unsubscribe) // RFC 8058 one-click, from mail clients
	mux.HandleFunc("GET /api/v1/domain-check", s.domainCheck)
	mux.HandleFunc("GET /login/oidc", s.oidcLogin)
	mux.HandleFunc("GET /login/oidc/callback", s.oidcCallback)
	mux.HandleFunc("GET /api/v1/probe/monitors", s.probeMonitors)
	mux.HandleFunc("POST /api/v1/probe/results", s.probeResults)
	s.apiRoutes(mux)
	mux.HandleFunc("GET /admin/export", func(w http.ResponseWriter, r *http.Request) {
		if u := s.user(r); u == nil || !u.Admin {
			http.Redirect(w, r, "/login?next=/admin/api", http.StatusSeeOther)
			return
		}
		s.config(w, r)
	})
	static := http.FileServerFS(staticFS)
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		static.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	// Rejects cross-site form posts by Sec-Fetch-Site/Origin; push scripts (curl) send neither and pass.
	return securityHeaders(http.NewCrossOriginProtection().Handler(limitBody(mux)))
}

// limitBody caps request bodies: 64 KiB, or 8 MiB for configuration imports and probe results.
func limitBody(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int64(64 << 10)
		if r.URL.Path == "/api/v1/config" || r.URL.Path == "/api/v1/probe/results" || r.URL.Path == "/admin/api" {
			n = 8 << 20
		}
		r.Body = http.MaxBytesReader(w, r.Body, n)
		h.ServeHTTP(w, r)
	})
}

const csp = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src data: https:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", csp)
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "same-origin")
		h.ServeHTTP(w, r)
	})
}

func (s *server) render(w http.ResponseWriter, r *http.Request, code int, name string, p page) {
	if p.User == nil {
		p.User = s.user(r)
	}
	p.Path, p.Base = r.URL.Path, scheme(s.https(r))+"://"+r.Host
	s.m.mu.Lock()
	p.Site = s.m.settings.Title
	p.CanRegister = s.m.settings.AllowRegistration || len(s.m.users) == 0
	p.MailReady = s.m.settings.SMTP.Host != "" && s.m.settings.URL != ""
	s.m.mu.Unlock()
	if s.oidc != nil {
		p.OIDC = s.oidc.cfg.Name
	}
	p.Managed = s.m.isManaged()
	if p.Lang == "" {
		p.Lang = "en"
	}
	if p.Flash == "" {
		p.Flash = map[string]string{"saved": "Saved.", "deleted": "Deleted.", "password": "Password changed.", "tested": "Saved. Test sent: check that it arrived.",
			"email": "Email address saved.", "2fa-on": "Two-factor authentication is on.", "2fa-off": "Two-factor authentication is off.",
			"reset": "Password changed. Log in with your new password.", "mail": "Saved. Test email sent: check the inbox.",
			"imported": "Configuration imported.", "logout-all": "Logged out everywhere else."}[r.URL.Query().Get("ok")]
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if err := s.tmpl.ExecuteTemplate(w, name, p); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

func (s *server) noUsers() bool {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return len(s.m.users) == 0
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	if slug := s.dashByHost(r.Host); slug != "" { // a dashboard's own domain
		r.SetPathValue("slug", slug)
		s.dashboard(w, r)
		return
	}
	if s.noUsers() {
		http.Redirect(w, r, "/register", http.StatusSeeOther)
		return
	}
	u := s.user(r)
	s.m.mu.Lock()
	ds := slices.Clone(s.m.dashboards)
	s.m.mu.Unlock()
	refresh, ok := s.refresh(w, r)
	if !ok {
		return
	}
	p := page{Title: "Dashboards", User: u, Refresh: refresh, Updated: time.Now().UTC().Format("15:04:05 UTC")}
	for _, d := range ds {
		if d.Public || u != nil {
			_, sum := s.m.view(d, false)
			p.Dashboards = append(p.Dashboards, dashView{d, sum})
		}
	}
	if len(p.Dashboards) == 1 && (u == nil || !u.Admin) { // nothing to choose from
		http.Redirect(w, r, "/d/"+p.Dashboards[0].Slug, http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "index", p)
}

// dashFor finds the dashboard named in the path and checks the viewer may see it; otherwise it answers itself.
func (s *server) dashFor(w http.ResponseWriter, r *http.Request) (Dashboard, bool) {
	s.m.mu.Lock()
	i := slices.IndexFunc(s.m.dashboards, func(d Dashboard) bool { return d.Slug == r.PathValue("slug") })
	var d Dashboard
	if i >= 0 {
		d = s.m.dashboards[i]
	}
	s.m.mu.Unlock()
	switch {
	case i < 0:
		s.render(w, r, http.StatusNotFound, "error", page{Title: "Not found", Error: "There is no dashboard here."})
	case !d.Public && s.user(r) == nil:
		http.Redirect(w, r, "/login?next="+url.QueryEscape("/d/"+d.Slug), http.StatusSeeOther)
	default:
		return d, true
	}
	return d, false
}

func (s *server) dashboard(w http.ResponseWriter, r *http.Request) {
	d, ok := s.dashFor(w, r)
	if !ok {
		return
	}
	u := s.user(r)
	refresh, ok := s.refresh(w, r)
	if !ok {
		return
	}
	groups, sum := s.m.view(d, u != nil && u.Admin) // targets and error text can reveal internal hosts
	lang := s.lang(r, d.Lang)
	for _, g := range groups {
		for i := range g.Endpoints {
			if g.Endpoints[i].Lang = lang; u != nil && u.Admin {
				g.Endpoints[i].Manage = r.URL.Path
			}
		}
	}
	p := page{Title: d.Title, Description: d.Description, User: u, Refresh: refresh, Dash: d, Lang: lang, SubMsg: r.URL.Query().Get("sub"),
		Groups: groups, Summary: sum, Notices: s.m.noticesFor(d.Groups, time.Now()), Updated: time.Now().UTC().Format("15:04:05 UTC"),
		Changes: s.m.outages(d, time.Now().Add(-7*24*time.Hour))}
	p.Live = "/d/" + d.Slug + "/events"
	if len(p.SubMsg) > 200 {
		p.SubMsg = ""
	}
	if d.CSS != "" {
		p.CSSV = cssVersion(d.CSS)
	}
	if d.Embed {
		w.Header().Set("Content-Security-Policy", strings.Replace(csp, "frame-ancestors 'none'", "frame-ancestors *", 1))
		p.Embed = r.URL.Query().Has("embed")
	}
	s.render(w, r, http.StatusOK, "dashboard", p)
}

const defaultRefresh = 30

// refresh returns the viewer's auto-reload interval in seconds. ?refresh=N stores it in a cookie and
// redirects to the clean URL (ok=false), so the meta refresh reloads a URL without the parameter.
func (s *server) refresh(w http.ResponseWriter, r *http.Request) (int, bool) {
	if q := r.URL.Query(); q.Has("refresh") {
		if n, err := strconv.Atoi(q.Get("refresh")); err == nil && (n == 0 || n >= 5 && n <= 3600) {
			http.SetCookie(w, &http.Cookie{Name: "refresh", Value: strconv.Itoa(n), Path: "/", MaxAge: 365 * 24 * 3600,
				HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteLaxMode})
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return 0, false
	}
	if c, err := r.Cookie("refresh"); err == nil {
		if n, err := strconv.Atoi(c.Value); err == nil && (n == 0 || n >= 5 && n <= 3600) {
			return n, true
		}
	}
	return defaultRefresh, true
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	next := safeNext(r.FormValue("next"))
	fail := func(code int, msg string) {
		s.render(w, r, code, "login", page{Title: "Log in", Next: next, Error: msg})
	}
	if s.lim.blocked(ip) {
		fail(http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	if tok := r.FormValue("token"); tok != "" { // step 2: the authenticator code
		u := s.fromToken(tok, "2fa:")
		if u == nil {
			fail(http.StatusUnauthorized, "That sign-in took too long. Log in again.")
			return
		}
		if s.lim.blocked("2fa:" + u.Name) { // per account too, so many IPs can't share the guessing
			fail(http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
			return
		}
		if err := s.m.useCode(u.Name, r.FormValue("code")); err != nil {
			s.lim.fail(ip)
			s.lim.fail("2fa:" + u.Name)
			log.Printf("2fa failed for %q from %s", u.Name, ip)
			s.render(w, r, http.StatusUnauthorized, "login2fa", page{Title: "Two-factor authentication", Next: next, Token: tok, Error: err.Error()})
			return
		}
		s.startSession(w, r, u.Name)
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("username")) // a username or an email address
	s.m.mu.Lock()
	i := slices.IndexFunc(s.m.users, func(u User) bool { return u.Name == name || u.Email != "" && strings.EqualFold(u.Email, name) })
	hash, totp, tag := dummyHash, "", ""
	if i >= 0 {
		name, hash, totp, tag = s.m.users[i].Name, []byte(s.m.users[i].PasswordHash), s.m.users[i].TOTP, s.m.users[i].tag()
	}
	s.m.mu.Unlock()
	if bcrypt.CompareHashAndPassword(hash, []byte(r.FormValue("password"))) != nil || i < 0 {
		s.lim.fail(ip)
		log.Printf("login failed for %q from %s", name, ip)
		fail(http.StatusUnauthorized, "Wrong username, email or password.")
		return
	}
	if totp != "" {
		tok := s.sign("2fa:"+name, tag, time.Now().Add(5*time.Minute))
		s.render(w, r, http.StatusOK, "login2fa", page{Title: "Two-factor authentication", Next: next, Token: tok})
		return
	}
	s.startSession(w, r, name)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// register creates an account. The first account is the admin; after that only when the admin allows it.
func (s *server) register(w http.ResponseWriter, r *http.Request) {
	setup := s.noUsers()
	p := page{Title: "Create account", Setup: setup}
	if setup {
		p.Title = "Set up Upbeat"
	}
	s.m.mu.Lock()
	open := setup || s.m.settings.AllowRegistration
	s.m.mu.Unlock()
	if !open {
		s.render(w, r, http.StatusForbidden, "error", page{Title: "Registration is closed", Error: "Ask an administrator for an account."})
		return
	}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "register", p)
		return
	}
	ip := s.clientIP(r)
	if s.lim.blocked(ip) {
		p.Error = "Too many attempts. Try again in a few minutes."
		s.render(w, r, http.StatusTooManyRequests, "register", p)
		return
	}
	s.lim.fail(ip) // every registration counts against the limit
	name := r.FormValue("username")
	admin, err := s.addUser(name, r.FormValue("email"), r.FormValue("password"), r.FormValue("password2"), false)
	if err != nil {
		p.Error = err.Error()
		s.render(w, r, http.StatusBadRequest, "register", p)
		return
	}
	log.Printf("registered %q (admin=%v) from %s", name, admin, ip)
	s.startSession(w, r, name)
	http.Redirect(w, r, map[bool]string{true: "/admin/monitors", false: "/"}[admin], http.StatusSeeOther)
}

// addUser validates and stores a new user; the first user ever is always an admin.
func (s *server) addUser(name, addr, pw, pw2 string, admin bool) (bool, error) {
	if !userRe.MatchString(name) {
		return false, errors.New("Username must be 2–32 letters, digits, dots, dashes or underscores.")
	}
	addr, err := parseEmail(addr)
	if err != nil {
		return false, err
	}
	if err := checkPassword(pw, pw2); err != nil {
		return false, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return false, err
	}
	err = s.m.edit(func() error {
		if slices.ContainsFunc(s.m.users, func(u User) bool { return strings.EqualFold(u.Name, name) }) {
			return errors.New("That username is taken.")
		}
		if emailTaken(s.m.users, addr, "") {
			return errors.New("That email address is already used by another account.")
		}
		admin = admin || len(s.m.users) == 0
		s.m.users = append(s.m.users, User{Name: name, PasswordHash: string(hash), Email: addr, Admin: admin})
		return nil
	})
	return admin, err
}

// emailTaken says whether another user than except has addr; emails log in, so they must be unique. Call with m.mu held.
func emailTaken(users []User, addr, except string) bool {
	return slices.ContainsFunc(users, func(u User) bool { return u.Name != except && strings.EqualFold(u.Email, addr) })
}

func checkPassword(pw, pw2 string) error {
	switch {
	case len(pw) < 8:
		return errors.New("Password must be at least 8 characters.")
	case len(pw) > 72:
		return errors.New("Password must be at most 72 characters.")
	case pw != pw2:
		return errors.New("Passwords do not match.")
	}
	return nil
}

func (s *server) account(w http.ResponseWriter, r *http.Request) {
	u := s.user(r)
	if u == nil {
		http.Redirect(w, r, "/login?next=/account", http.StatusSeeOther)
		return
	}
	p := page{Title: "Account", User: u}
	if r.Method == http.MethodGet {
		if r.URL.Query().Has("2fa") && u.TOTP == "" {
			s.totpSetup(&p, newTOTPSecret())
		}
		s.render(w, r, http.StatusOK, "account", p)
		return
	}
	ip := s.clientIP(r)
	if s.lim.blocked(ip) {
		p.Error = "Too many attempts. Try again in a few minutes."
		s.render(w, r, http.StatusTooManyRequests, "account", p)
		return
	}
	// Every change needs proof beyond the session cookie: the current password, or an authenticator code.
	current := func() error {
		if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(r.FormValue("current"))) != nil {
			s.lim.fail(ip)
			return errors.New("Current password is wrong.")
		}
		return nil
	}
	var err error
	var done string
	switch r.FormValue("action") {
	case "email":
		addr := strings.TrimSpace(r.FormValue("email"))
		if err = current(); err == nil {
			addr, err = parseEmail(addr)
		}
		if err == nil {
			err = s.m.editUser(u.Name, func(x *User) error {
				if emailTaken(s.m.users, addr, u.Name) {
					return errors.New("That email address is already used by another account.")
				}
				x.Email = addr
				return nil
			})
		}
		if err == nil && u.Email != "" && u.Email != addr { // tell the old address, in case this wasn't them
			s.notice(u.Email, noticeEmail("Your email address was changed", "Your email address was changed",
				"The email address on your account "+u.Name+" was changed to "+cmp(addr, "none")+". Password resets now go there."))
		}
		done = "email"
	case "2fa-on":
		secret := r.FormValue("secret")
		key, kerr := b32.DecodeString(secret)
		step := totpMatch(secret, r.FormValue("code"))
		switch {
		case u.TOTP != "":
			err = errors.New("Two-factor authentication is already on.")
		case kerr != nil || len(key) < 16:
			err = errors.New("Start again: the setup key is broken.")
		case step == 0:
			s.lim.fail(ip)
			err = errors.New("That code didn't match. Enter the newest code, and check that your phone's clock is set automatically.")
			s.totpSetup(&p, secret)
		default:
			p.Codes = recoveryCodes()
			err = s.m.editUser(u.Name, func(x *User) error {
				x.TOTP, x.TOTPStep, x.Recovery = secret, step, nil
				for _, c := range p.Codes {
					x.Recovery = append(x.Recovery, hashToken(c))
				}
				return nil
			})
			s.notice(u.Email, noticeEmail("Two-factor authentication is on", "Two-factor authentication is on",
				"Signing in to "+u.Name+" now needs a code from your authenticator app as well as your password."))
			if err == nil { // show the recovery codes once, instead of redirecting
				p.User.TOTP, p.Flash = secret, "Two-factor authentication is on. Save your recovery codes now."
				s.render(w, r, http.StatusOK, "account", p)
				return
			}
		}
		done = "2fa-on"
	case "2fa-off":
		if err = s.m.useCode(u.Name, r.FormValue("code")); err != nil {
			s.lim.fail(ip)
		} else {
			err = s.m.editUser(u.Name, func(x *User) error { x.TOTP, x.TOTPStep, x.Recovery = "", 0, nil; return nil })
			s.notice(u.Email, noticeEmail("Two-factor authentication is off", "Two-factor authentication was turned off",
				"Signing in to "+u.Name+" now needs only your password."))
		}
		done = "2fa-off"
	case "logout-all":
		if err = current(); err == nil {
			err = s.m.editUser(u.Name, func(x *User) error { x.Gen++; return nil })
		}
		if err == nil {
			s.startSession(w, r, u.Name) // this browser stays in
		}
		done = "logout-all"
	default:
		if err = checkPassword(r.FormValue("new"), r.FormValue("new2")); err == nil {
			err = current()
		}
		if err == nil {
			err = s.setPassword(u.Name, r.FormValue("new"), "")
		}
		if err == nil {
			s.startSession(w, r, u.Name) // keep this browser logged in; all others are now out
		}
		done = "password"
	}
	if err != nil {
		p.Error = err.Error()
		s.render(w, r, http.StatusBadRequest, "account", p)
		return
	}
	http.Redirect(w, r, "/account?ok="+done, http.StatusSeeOther)
}

func (s *server) totpSetup(p *page, secret string) {
	s.m.mu.Lock()
	site := s.m.settings.Title
	s.m.mu.Unlock()
	p.TOTPSecret, p.TOTPQR = secret, totpQR(site, p.User.Name, secret)
}

// setPassword stores a new password, which ends every session of the user. With tag set, only if the
// password is still the one tag was made from (a reset link works once). Emails the user a notice.
func (s *server) setPassword(name, pw, tag string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return err
	}
	var addr string
	err = s.m.editUser(name, func(x *User) error {
		if tag != "" && x.tag() != tag {
			return errors.New("This reset link was already used.")
		}
		x.PasswordHash, addr = string(hash), x.Email
		return nil
	})
	if err == nil {
		s.notice(addr, noticeEmail("Your password was changed", "Your password was changed",
			"The password for your account "+name+" was just changed. You've been logged out everywhere else."))
	}
	return err
}

// notice emails a security notice in the background, when the user has an address and email is set up.
func (s *server) notice(to string, e email) {
	if to == "" || !s.m.mailReady() {
		return
	}
	go func() {
		if err := s.m.mail(to, e); err != nil {
			log.Printf("email to %s: %v", to, err)
		}
	}()
}

// forgot emails a reset link. It answers the same whether or not the account exists.
func (s *server) forgot(w http.ResponseWriter, r *http.Request) {
	p := page{Title: "Reset password"}
	if !s.m.mailReady() {
		s.render(w, r, http.StatusNotFound, "error", page{Title: "Reset password", Error: "Password reset by email isn't set up here. Ask an administrator to set a new password for you."})
		return
	}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "forgot", p)
		return
	}
	ip := s.clientIP(r)
	if s.lim.blocked(ip) {
		p.Error = "Too many attempts. Try again in a few minutes."
		s.render(w, r, http.StatusTooManyRequests, "forgot", p)
		return
	}
	s.lim.fail(ip) // every request counts against the limit
	who := strings.TrimSpace(r.FormValue("who"))
	s.m.mu.Lock()
	i := slices.IndexFunc(s.m.users, func(u User) bool {
		return strings.EqualFold(u.Name, who) || u.Email != "" && strings.EqualFold(u.Email, who)
	})
	var u User
	if i >= 0 && who != "" {
		u = s.m.users[i]
	}
	s.m.mu.Unlock()
	if u.Email != "" && !s.lim.blocked("reset:"+u.Name) { // at most 5 emails per account per 15 min
		s.lim.fail("reset:" + u.Name)
		tok := s.sign("reset:"+u.Name, u.tag(), time.Now().Add(time.Hour))
		log.Printf("password reset requested for %q from %s", u.Name, ip)
		s.notice(u.Email, resetEmail(u.Name, "/reset?t="+url.QueryEscape(tok)))
	}
	p.Flash = "If that account has an email address, a reset link is on its way. It works for one hour."
	s.render(w, r, http.StatusOK, "forgot", p)
}

// reset sets a new password from an emailed link. Two-factor stays on: the next login still asks for a code.
func (s *server) reset(w http.ResponseWriter, r *http.Request) {
	tok := r.FormValue("t")
	u := s.fromToken(tok, "reset:")
	if u == nil {
		s.render(w, r, http.StatusBadRequest, "error", page{Title: "Link expired", Error: "This reset link has expired or was already used. Request a new one from the login page."})
		return
	}
	p := page{Title: "Choose a new password", Token: tok, Description: u.Name}
	if r.Method == http.MethodPost {
		ip := s.clientIP(r)
		err := checkPassword(r.FormValue("new"), r.FormValue("new2"))
		if err == nil && s.lim.blocked(ip) {
			err = errors.New("Too many attempts. Try again in a few minutes.")
		}
		if err == nil {
			_, tag, _ := s.unsign(tok)
			err = s.setPassword(u.Name, r.FormValue("new"), tag)
		}
		if err == nil {
			log.Printf("password reset for %q from %s", u.Name, ip)
			http.Redirect(w, r, "/login?ok=reset", http.StatusSeeOther)
			return
		}
		p.Error = err.Error()
	}
	s.render(w, r, http.StatusOK, "reset", p)
}

func (s *server) startSession(w http.ResponseWriter, r *http.Request, name string) {
	s.m.mu.Lock()
	i := slices.IndexFunc(s.m.users, func(u User) bool { return u.Name == name })
	tag := ""
	if i >= 0 {
		tag = s.m.users[i].tag()
	}
	s.m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: s.sign(name, tag, time.Now().Add(sessionTTL)), Path: "/",
		MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteLaxMode})
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// push accepts Gatus-compatible reports: POST /api/v1/endpoints/{key}/external?success=true&error=..&duration=3s
func (s *server) push(w http.ResponseWriter, r *http.Request) {
	s.m.mu.Lock()
	e := s.m.byKey[r.PathValue("key")]
	var want string
	if e != nil && e.Kind() == "push" {
		want = e.Token
	}
	s.m.mu.Unlock()
	if op := r.PathValue("op"); want == "" || op != "" && op != "start" {
		http.NotFound(w, r)
		return
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(tok), []byte(want)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	now := time.Now()
	if r.PathValue("op") == "start" { // the job began: its duration is measured, and a run that never finishes is noticed
		s.m.mu.Lock()
		e.Started = now
		s.m.mu.Unlock()
		s.m.dirty.Store(true)
		w.Write([]byte("ok"))
		return
	}
	q := r.URL.Query()
	ok, err := strconv.ParseBool(q.Get("success"))
	code, cerr := strconv.Atoi(q.Get("exit_code"))
	switch {
	case q.Has("exit_code") && cerr != nil:
		http.Error(w, "exit_code must be a number", http.StatusBadRequest)
		return
	case q.Has("exit_code") && !q.Has("success"):
		ok, err = code == 0, nil
	}
	if err != nil {
		http.Error(w, "success must be true or false (or give exit_code)", http.StatusBadRequest)
		return
	}
	res := Result{Time: now, Success: ok, Error: q.Get("error")}
	if !ok && res.Error == "" && q.Has("exit_code") {
		res.Error = "exit code " + strconv.Itoa(code)
	}
	if len(res.Error) > 200 {
		res.Error = strings.ToValidUTF8(res.Error[:200], "") + "…"
	}
	if d := q.Get("duration"); d != "" {
		if res.Duration, err = time.ParseDuration(d); err != nil {
			http.Error(w, "bad duration", http.StatusBadRequest)
			return
		}
	}
	s.m.mu.Lock()
	started, cfg := e.Started, e.EndpointCfg
	e.Started = time.Time{}
	s.m.mu.Unlock()
	if !q.Has("duration") && !started.IsZero() {
		res.Duration = now.Sub(started)
	}
	if ok {
		res = judge(slow(Result{Time: res.Time, Duration: res.Duration}, &cfg), &cfg) // MaxResponseTime is the longest a run may take
	} else if res.Error == "" {
		res.Error = "reported failure"
	}
	s.m.record(e, res)
	w.Write([]byte("ok"))
}

// tag binds a session to the password it was issued under and the user's session generation:
// changing the password or "log out everywhere" ends every other session.
func (u User) tag() string {
	v := u.PasswordHash
	if u.Gen != 0 { // generation 0 keeps the tags of sessions made before generations existed
		v += "|" + strconv.Itoa(u.Gen)
	}
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// shortcut: stateless HMAC sessions; one stolen cookie can't be revoked alone. Changing the password, "log out everywhere", deleting the user or rotating the secret logs it out.
func (s *server) sign(name, tag string, exp time.Time) string {
	v := []byte(name + "|" + strconv.FormatInt(exp.Unix(), 10) + "|" + tag)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(v)
	return base64.RawURLEncoding.EncodeToString(v) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// user returns a copy of the logged-in user, or nil.
func (s *server) user(r *http.Request) *User {
	c, err := r.Cookie("session")
	if err != nil {
		return nil
	}
	name, tag, ok := s.unsign(c.Value)
	if !ok {
		return nil
	}
	return s.lookup(name, tag)
}

// fromToken checks a 2FA or reset token: purpose prefix, signature, expiry and unchanged password.
// User names can't contain ':', so these tokens never pass as a session.
func (s *server) fromToken(tok, purpose string) *User {
	name, tag, ok := s.unsign(tok)
	if name, found := strings.CutPrefix(name, purpose); ok && found {
		return s.lookup(name, tag)
	}
	return nil
}

// unsign checks a value made by sign and returns its name and password tag.
func (s *server) unsign(val string) (name, tag string, ok bool) {
	p, sig, _ := strings.Cut(val, ".")
	v, err1 := base64.RawURLEncoding.DecodeString(p)
	got, err2 := base64.RawURLEncoding.DecodeString(sig)
	if err1 != nil || err2 != nil {
		return "", "", false
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(v)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return "", "", false
	}
	rest, tag, ok1 := cutLast(string(v))
	name, expS, ok2 := cutLast(rest)
	if !ok1 || !ok2 {
		return "", "", false
	}
	exp, err := strconv.ParseInt(expS, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", "", false
	}
	return name, tag, true
}

// lookup returns a copy of the user if their password is still the one tag was made from.
func (s *server) lookup(name, tag string) *User {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	for _, u := range s.m.users {
		if u.Name == name {
			if subtle.ConstantTimeCompare([]byte(tag), []byte(u.tag())) != 1 {
				return nil // password changed since this session began
			}
			return &u
		}
	}
	return nil // user was deleted
}

// cutLast splits at the last '|' (user names may contain '|').
func cutLast(v string) (before, after string, ok bool) {
	i := strings.LastIndexByte(v, '|')
	if i < 0 {
		return "", "", false
	}
	return v[:i], v[i+1:], true
}

func (s *server) clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); s.cfg.TrustProxy && xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[len(parts)-1]) // last hop = what our proxy saw
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

// base is this site's scheme://host as the client sees it, for absolute links.
func (s *server) base(r *http.Request) string { return scheme(s.https(r)) + "://" + r.Host }

func (s *server) https(r *http.Request) bool {
	return r.TLS != nil || (s.cfg.TrustProxy && r.Header.Get("X-Forwarded-Proto") == "https")
}

// safeNext only allows local paths, preventing open redirects.
func safeNext(n string) string {
	if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.Contains(n, `\`) || strings.ContainsFunc(n, unicode.IsControl) {
		return "/"
	}
	return n
}

type attempts struct {
	n     int
	reset time.Time
}

// limiter: 5 failed logins (or registrations) per IP per 15 minutes.
type limiter struct {
	mu sync.Mutex
	m  map[string]*attempts
}

func (l *limiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.m[ip]
	return a != nil && a.n >= 5 && time.Now().Before(a.reset)
}

func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.m) > 10000 {
		for k, a := range l.m {
			if now.After(a.reset) {
				delete(l.m, k)
			}
		}
	}
	a := l.m[ip]
	if a == nil || now.After(a.reset) {
		a = &attempts{reset: now.Add(15 * time.Minute)}
		l.m[ip] = a
	}
	a.n++
}
