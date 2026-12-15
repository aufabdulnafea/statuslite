package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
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
}

type dashView struct {
	Dashboard
	Summary summary
}

type page struct {
	Site, Title, Error, Flash, Next string
	User                            *User
	Setup, CanRegister              bool
	Refresh                         int // seconds between auto-reloads; 0 = off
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
		"secs": func(n int) string { return fmtDur(time.Duration(n) * time.Second) }}
	s := &server{cfg: cfg, m: m, secret: []byte(secret), tmpl: template.Must(template.New("").Funcs(funcs).Parse(uiHTML)), lim: limiter{m: map[string]*attempts{}}}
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
	mux.HandleFunc("GET /account", s.account)
	mux.HandleFunc("POST /account", s.account)
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/monitors", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /admin/{section}", s.admin)
	mux.HandleFunc("POST /admin/{section}", s.admin)
	mux.HandleFunc("POST /api/v1/endpoints/{key}/external", s.push)
	static := http.FileServerFS(staticFS)
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=300")
		static.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	// Rejects cross-site form posts by Sec-Fetch-Site/Origin; push scripts (curl) send neither and pass.
	return securityHeaders(http.NewCrossOriginProtection().Handler(http.MaxBytesHandler(mux, 64<<10)))
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "same-origin")
		h.ServeHTTP(w, r)
	})
}

func (s *server) render(w http.ResponseWriter, r *http.Request, code int, name string, p page) {
	if p.User == nil {
		p.User = s.user(r)
	}
	p.Path = r.URL.Path
	s.m.mu.Lock()
	p.Site = s.m.settings.Title
	p.CanRegister = s.m.settings.AllowRegistration || len(s.m.users) == 0
	s.m.mu.Unlock()
	if p.Flash == "" {
		p.Flash = map[string]string{"saved": "Saved.", "deleted": "Deleted.", "password": "Password changed.", "tested": "Saved. Test sent: check that it arrived."}[r.URL.Query().Get("ok")]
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
			_, sum := s.m.view(d.Groups, false)
			p.Dashboards = append(p.Dashboards, dashView{d, sum})
		}
	}
	if len(p.Dashboards) == 1 && (u == nil || !u.Admin) { // nothing to choose from
		http.Redirect(w, r, "/d/"+p.Dashboards[0].Slug, http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "index", p)
}

func (s *server) dashboard(w http.ResponseWriter, r *http.Request) {
	u := s.user(r)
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
	case !d.Public && u == nil:
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
	default:
		refresh, ok := s.refresh(w, r)
		if !ok {
			return
		}
		groups, sum := s.m.view(d.Groups, u != nil && u.Admin) // targets and error text can reveal internal hosts
		if u != nil && u.Admin {
			for _, g := range groups {
				for i := range g.Endpoints {
					g.Endpoints[i].Manage = r.URL.Path
				}
			}
		}
		s.render(w, r, http.StatusOK, "dashboard", page{Title: d.Title, Description: d.Description, User: u, Refresh: refresh, Dash: d,
			Groups: groups, Summary: sum, Updated: time.Now().UTC().Format("15:04:05 UTC")})
	}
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
	name := r.FormValue("username")
	s.m.mu.Lock()
	i := slices.IndexFunc(s.m.users, func(u User) bool { return u.Name == name })
	hash := dummyHash
	if i >= 0 {
		hash = []byte(s.m.users[i].PasswordHash)
	}
	s.m.mu.Unlock()
	if bcrypt.CompareHashAndPassword(hash, []byte(r.FormValue("password"))) != nil || i < 0 {
		s.lim.fail(ip)
		log.Printf("login failed for %q from %s", name, ip)
		fail(http.StatusUnauthorized, "Wrong username or password.")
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
	admin, err := s.addUser(name, r.FormValue("password"), r.FormValue("password2"), false)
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
func (s *server) addUser(name, pw, pw2 string, admin bool) (bool, error) {
	if !userRe.MatchString(name) {
		return false, errors.New("Username must be 2–32 letters, digits, dots, dashes or underscores.")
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
		admin = admin || len(s.m.users) == 0
		s.m.users = append(s.m.users, User{Name: name, PasswordHash: string(hash), Admin: admin})
		return nil
	})
	return admin, err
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
		s.render(w, r, http.StatusOK, "account", p)
		return
	}
	ip := s.clientIP(r)
	err := checkPassword(r.FormValue("new"), r.FormValue("new2"))
	if err == nil && s.lim.blocked(ip) {
		err = errors.New("Too many attempts. Try again in a few minutes.")
	} else if err == nil && bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(r.FormValue("current"))) != nil {
		s.lim.fail(ip)
		err = errors.New("Current password is wrong.")
	}
	var hash []byte
	if err == nil {
		hash, err = bcrypt.GenerateFromPassword([]byte(r.FormValue("new")), bcryptCost)
	}
	if err == nil {
		err = s.m.edit(func() error {
			for i := range s.m.users {
				if s.m.users[i].Name == u.Name {
					s.m.users[i].PasswordHash = string(hash)
				}
			}
			return nil
		})
	}
	if err != nil {
		p.Error = err.Error()
		s.render(w, r, http.StatusBadRequest, "account", p)
		return
	}
	s.startSession(w, r, u.Name) // keep this browser logged in; all others are now out
	http.Redirect(w, r, "/account?ok=password", http.StatusSeeOther)
}

func (s *server) startSession(w http.ResponseWriter, r *http.Request, name string) {
	s.m.mu.Lock()
	i := slices.IndexFunc(s.m.users, func(u User) bool { return u.Name == name })
	hash := ""
	if i >= 0 {
		hash = s.m.users[i].PasswordHash
	}
	s.m.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: s.sign(name, hash, time.Now().Add(sessionTTL)), Path: "/",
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
	if want == "" {
		http.NotFound(w, r)
		return
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(tok), []byte(want)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	ok, err := strconv.ParseBool(q.Get("success"))
	if err != nil {
		http.Error(w, "success must be true or false", http.StatusBadRequest)
		return
	}
	res := Result{Time: time.Now(), Success: ok, Error: q.Get("error")}
	if len(res.Error) > 200 {
		res.Error = strings.ToValidUTF8(res.Error[:200], "") + "…"
	}
	if d := q.Get("duration"); d != "" {
		if res.Duration, err = time.ParseDuration(d); err != nil {
			http.Error(w, "bad duration", http.StatusBadRequest)
			return
		}
	}
	if ok {
		res.Error = ""
	} else if res.Error == "" {
		res.Error = "reported failure"
	}
	s.m.record(e, res)
	w.Write([]byte("ok"))
}

// pwTag binds a session to the password it was issued under: changing the password ends every other session.
func pwTag(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// shortcut: stateless HMAC sessions; one stolen cookie can't be revoked alone. Changing the password, deleting the user or rotating the secret logs it out.
func (s *server) sign(name, pwHash string, exp time.Time) string {
	v := []byte(name + "|" + strconv.FormatInt(exp.Unix(), 10) + "|" + pwTag(pwHash))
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
	p, sig, _ := strings.Cut(c.Value, ".")
	v, err1 := base64.RawURLEncoding.DecodeString(p)
	got, err2 := base64.RawURLEncoding.DecodeString(sig)
	if err1 != nil || err2 != nil {
		return nil
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(v)
	if !hmac.Equal(got, mac.Sum(nil)) {
		return nil
	}
	rest, tag, ok1 := cutLast(string(v))
	name, expS, ok2 := cutLast(rest)
	if !ok1 || !ok2 {
		return nil
	}
	exp, err := strconv.ParseInt(expS, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return nil
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	for _, u := range s.m.users {
		if u.Name == name {
			if subtle.ConstantTimeCompare([]byte(tag), []byte(pwTag(u.PasswordHash))) != 1 {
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
