package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const pushToken = "push-token-0123456789"

func init() { bcryptCost, retryDelays = bcrypt.MinCost, nil }

func testServer(t *testing.T) (*Monitor, http.Handler, *[]string) {
	t.Helper()
	hash, _ := bcrypt.GenerateFromPassword([]byte("hunter22"), bcrypt.MinCost)
	cfg := &Config{
		SessionSecret: strings.Repeat("s", 32),
		Users:         []User{{Name: "admin", PasswordHash: string(hash)}},
		Dashboards: []Dashboard{
			{Slug: "pub", Title: "Public", Public: true, Groups: []string{"web"}},
			{Slug: "ops", Title: "Ops", Groups: []string{"web", "jobs"}},
		},
		Endpoints:         []EndpointCfg{{Name: "site", Group: "web", URL: "http://example.invalid"}},
		ExternalEndpoints: []EndpointCfg{{Name: "cron-job", Group: "jobs", Token: pushToken, Heartbeat: time.Hour, Alert: &AlertCfg{FailureThreshold: 1}}},
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	m := newMonitor(cfg)
	var alerts []string
	m.notify = func(ev Event) { alerts = append(alerts, ev.Text()) }
	return m, newServer(cfg, m), &alerts
}

func do(h http.Handler, method, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestKeyMatchesGatus(t *testing.T) {
	if k := key("jobs", "cron-job"); k != "jobs_cron-job" {
		t.Fatal(k)
	}
	if k := key("My Group", "a.b_c"); k != "my-group_a-b-c" {
		t.Fatal(k)
	}
}

func TestAlertThresholds(t *testing.T) {
	m, _, alerts := testServer(t)
	e := m.byKey["web_site"]
	e.Alert = &AlertCfg{FailureThreshold: 2, SuccessThreshold: 2}
	for _, ok := range []bool{false, false, false, true, true, true} {
		m.record(e, Result{Success: ok, Error: "x"})
	}
	if len(*alerts) != 2 || !strings.Contains((*alerts)[0], "DOWN") || !strings.Contains((*alerts)[1], "recovered") {
		t.Fatal(*alerts)
	}
}

func TestCheck(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			w.WriteHeader(500)
		}
		w.Write([]byte("hello ok"))
	}))
	defer ts.Close()
	c := ts.Client()
	for _, tc := range []struct {
		cfg  EndpointCfg
		want bool
	}{
		{EndpointCfg{URL: ts.URL, BodyContains: "ok"}, true},
		{EndpointCfg{URL: ts.URL, BodyContains: "nope"}, false},
		{EndpointCfg{URL: ts.URL + "/bad"}, false},
	} {
		tc.cfg.Status, tc.cfg.Timeout = 200, time.Second
		if r := check(c, &tc.cfg); r.Success != tc.want {
			t.Errorf("%+v: got %+v", tc.cfg, r)
		}
	}
}

func TestHeartbeat(t *testing.T) {
	m, _, alerts := testServer(t)
	e := m.byKey["jobs_cron-job"]
	m.checkHeartbeat(e, time.Now())
	m.checkHeartbeat(e, time.Now().Add(2*time.Hour))
	if len(e.Results) != 1 || len(*alerts) != 1 {
		t.Fatal(e.Results, *alerts)
	}
}

func TestAuthAndDashboards(t *testing.T) {
	m, h, _ := testServer(t)

	if w := do(h, "GET", "/d/pub", "", nil); w.Code != 200 {
		t.Fatal("public dashboard", w.Code)
	}
	if w := do(h, "GET", "/d/ops", "", nil); w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Fatal("private dashboard should redirect", w.Code)
	}
	if w := do(h, "GET", "/", "", nil); strings.Contains(w.Body.String(), "/d/ops") {
		t.Fatal("index leaks private dashboard")
	}
	if w := do(h, "POST", "/login", "username=admin&password=wrong", nil); w.Code != 401 {
		t.Fatal("bad login", w.Code)
	}
	w := do(h, "POST", "/login", url.Values{"username": {"admin"}, "password": {"hunter22"}, "next": {"//evil.com"}}.Encode(), nil)
	if w.Code != 303 || w.Header().Get("Location") != "/" {
		t.Fatal("login", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0]
	if w := do(h, "GET", "/d/ops", "", map[string]string{"Cookie": "session=" + cookie.Value}); w.Code != 200 {
		t.Fatal("private dashboard with session", w.Code)
	}
	tampered := "session=" + cookie.Value[:len(cookie.Value)-2] + "xx"
	if w := do(h, "GET", "/d/ops", "", map[string]string{"Cookie": tampered}); w.Code != 303 {
		t.Fatal("tampered cookie accepted")
	}

	// push
	p := "/api/v1/endpoints/jobs_cron-job/external?success=false&error=exit-1"
	if w := do(h, "POST", p, "", map[string]string{"Authorization": "Bearer nope"}); w.Code != 401 {
		t.Fatal("bad token", w.Code)
	}
	if w := do(h, "POST", "/api/v1/endpoints/web_site/external?success=true", "", map[string]string{"Authorization": "Bearer "}); w.Code != 404 {
		t.Fatal("push to pull endpoint", w.Code)
	}
	if w := do(h, "POST", p, "", map[string]string{"Authorization": "Bearer " + pushToken}); w.Code != 200 {
		t.Fatal("push", w.Code)
	}
	if r := m.byKey["jobs_cron-job"].Results; len(r) != 1 || r[0].Success || r[0].Error != "exit-1" {
		t.Fatal(r)
	}
}

func TestLoginRateLimit(t *testing.T) {
	_, h, _ := testServer(t)
	for range 5 {
		do(h, "POST", "/login", "username=admin&password=wrong", nil)
	}
	if w := do(h, "POST", "/login", "username=admin&password=hunter22", nil); w.Code != 429 {
		t.Fatal("expected rate limit", w.Code)
	}
}

func loginAs(t *testing.T, h http.Handler, user, pw string) map[string]string {
	t.Helper()
	w := do(h, "POST", "/login", url.Values{"username": {user}, "password": {pw}}.Encode(), nil)
	if w.Code != 303 {
		t.Fatalf("login %s: %d", user, w.Code)
	}
	return map[string]string{"Cookie": "session=" + w.Result().Cookies()[0].Value}
}

func TestSetupAndRegistration(t *testing.T) {
	m := newMonitor(&Config{})
	h := newServer(&Config{}, m)
	if w := do(h, "GET", "/", "", nil); w.Code != 303 || w.Header().Get("Location") != "/register" {
		t.Fatal("fresh install should send to setup", w.Code)
	}
	reg := func(name string) *httptest.ResponseRecorder {
		return do(h, "POST", "/register", url.Values{"username": {name}, "email": {name + "@example.com"}, "password": {"password1"}, "password2": {"password1"}}.Encode(), nil)
	}
	if w := do(h, "POST", "/register", "username=boss&password=password1&password2=password1", nil); w.Code != 400 || len(m.users) != 0 {
		t.Fatal("email must be required", w.Code)
	}
	if w := reg("boss"); w.Code != 303 || !m.users[0].Admin {
		t.Fatal("first user must be admin", w.Code, m.users)
	}
	if w := reg("eve"); w.Code != 403 {
		t.Fatal("registration must be closed by default", w.Code)
	}
	admin := loginAs(t, h, "boss", "password1")
	if w := do(h, "POST", "/admin/users", "action=registration&allow_registration=1", admin); w.Code != 303 || !m.settings.AllowRegistration {
		t.Fatal("open registration", w.Code)
	}
	if w := reg("bob"); w.Code != 303 || m.users[1].Admin {
		t.Fatal("later users are viewers", w.Code, m.users)
	}
	if w := reg("BOB"); w.Code != 400 {
		t.Fatal("duplicate username (case-insensitive)", w.Code)
	}
	bob := loginAs(t, h, "bob", "password1")
	if w := do(h, "GET", "/admin/monitors", "", bob); w.Code != 403 {
		t.Fatal("viewer reached admin", w.Code)
	}
	if w := do(h, "POST", "/admin/users", "action=delete&name=boss", admin); w.Code != 400 {
		t.Fatal("admin deleted self", w.Code)
	}
	if w := do(h, "POST", "/admin/users", "action=delete&name=bob", admin); w.Code != 303 || len(m.users) != 1 {
		t.Fatal("delete user", w.Code)
	}
	if w := do(h, "GET", "/account", "", bob); w.Code != 303 {
		t.Fatal("deleted user's session still works", w.Code)
	}
	// cross-site form posts are rejected
	hdr := map[string]string{"Cookie": admin["Cookie"], "Sec-Fetch-Site": "cross-site"}
	if w := do(h, "POST", "/admin/settings", "title=pwned", hdr); w.Code != 403 {
		t.Fatal("CSRF not blocked", w.Code)
	}
}

func TestAdminMonitorsAndDashboards(t *testing.T) {
	m, h, _ := testServer(t)
	admin := loginAs(t, h, "admin", "hunter22")
	form := url.Values{"kind": {"http"}, "name": {"api"}, "group": {"web"}, "url": {"https://example.com"}, "interval": {"30s"}, "alert": {"1"}}
	if w := do(h, "POST", "/admin/monitors", form.Encode(), admin); w.Code != 303 {
		t.Fatal("add http monitor", w.Code, w.Body.String())
	}
	e := m.byKey["web_api"]
	if e == nil || e.Interval != 30*time.Second || e.Status != 200 || e.Alert.FailureThreshold != 3 {
		t.Fatalf("%+v", e)
	}
	if w := do(h, "POST", "/admin/monitors", form.Encode(), admin); w.Code != 400 {
		t.Fatal("duplicate name accepted", w.Code)
	}
	form = url.Values{"kind": {"tcp"}, "name": {"db"}, "group": {"infra"}, "host": {"localhost"}}
	if w := do(h, "POST", "/admin/monitors", form.Encode(), admin); w.Code != 400 {
		t.Fatal("tcp without port accepted", w.Code)
	}
	form = url.Values{"kind": {"push"}, "name": {"backup"}, "group": {"jobs"}, "heartbeat": {"2h"}}
	if w := do(h, "POST", "/admin/monitors", form.Encode(), admin); w.Code != 303 {
		t.Fatal("add push monitor", w.Code, w.Body.String())
	}
	tok := m.byKey["jobs_backup"].Token
	if w := do(h, "POST", "/api/v1/endpoints/jobs_backup/external?success=true", "", map[string]string{"Authorization": "Bearer " + tok}); w.Code != 200 {
		t.Fatal("push to new monitor", w.Code)
	}
	if w := do(h, "GET", "/admin/monitors?id="+m.byKey["jobs_backup"].ID, "", admin); w.Code != 200 || !strings.Contains(w.Body.String(), "/api/v1/endpoints/jobs_backup/external") {
		t.Fatal("edit page should show push URL", w.Code)
	}
	if w := do(h, "POST", "/admin/monitors", "action=delete&id="+e.ID, admin); w.Code != 303 || m.byKey["web_api"] != nil {
		t.Fatal("delete monitor", w.Code)
	}

	// dashboards: create a private one with all groups, then rename it
	if w := do(h, "POST", "/admin/dashboards", "slug=all&title=Everything", admin); w.Code != 303 {
		t.Fatal("add dashboard", w.Code)
	}
	if w := do(h, "GET", "/d/all", "", nil); w.Code != 303 {
		t.Fatal("new dashboard should be private", w.Code)
	}
	if w := do(h, "GET", "/d/all", "", admin); w.Code != 200 || !strings.Contains(w.Body.String(), "backup") {
		t.Fatal("empty groups should show all monitors", w.Code)
	}
	if w := do(h, "POST", "/admin/dashboards", "orig=all&slug=pub&title=x", admin); w.Code != 400 {
		t.Fatal("slug clash accepted", w.Code)
	}
	if w := do(h, "POST", "/admin/dashboards", "orig=all&slug=everything&title=x&public=1", admin); w.Code != 303 || m.dashboards[2].Slug != "everything" {
		t.Fatal("rename dashboard", w.Code, m.dashboards)
	}
	for _, p := range []string{"/", "/admin/monitors", "/admin/monitors?new", "/admin/dashboards", "/admin/dashboards?id=pub", "/admin/notifications", "/admin/notifications?new", "/admin/users", "/admin/settings", "/account"} {
		if w := do(h, "GET", p, "", admin); w.Code != 200 {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
}

func TestNotifiers(t *testing.T) {
	var got *http.Request
	var body string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, body = r, string(b)
	}))
	defer ts.Close()
	ev := Event{Group: "web", Name: "api", Down: true, Error: "boom"}
	for _, tc := range []struct {
		n          Notifier
		path, want string
		hdr        [2]string
	}{
		{Notifier{Type: "ntfy", URL: ts.URL + "/alerts", Token: "tk"}, "/alerts", "web/api is DOWN: boom", [2]string{"Authorization", "Bearer tk"}},
		{Notifier{Type: "discord", URL: ts.URL + "/hook"}, "/hook", `"content":`, [2]string{"Content-Type", "application/json"}},
		{Notifier{Type: "gotify", URL: ts.URL + "/", Token: "gk"}, "/message", `"priority":8`, [2]string{"X-Gotify-Key", "gk"}},
		{Notifier{Type: "webhook", URL: ts.URL}, "/", `"status":"down"`, [2]string{"Content-Type", "application/json"}},
	} {
		tc.n.Name = tc.n.Type
		if err := tc.n.validate(); err != nil {
			t.Fatal(tc.n.Type, err)
		}
		if err := send(tc.n, ev); err != nil {
			t.Fatal(tc.n.Type, err)
		}
		if got.URL.Path != tc.path || !strings.Contains(body, tc.want) || got.Header.Get(tc.hdr[0]) != tc.hdr[1] {
			t.Errorf("%s: %s %q %v", tc.n.Type, got.URL.Path, body, got.Header)
		}
	}
	if err := (&Notifier{Name: "x", Type: "telegram", Token: "t"}).validate(); err == nil {
		t.Error("telegram without chat id accepted")
	}
}

func TestTCPCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	c := EndpointCfg{Name: "x", Group: "g", URL: "tcp://" + addr}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	if r := check(nil, &c); !r.Success {
		t.Fatal(r)
	}
	ln.Close()
	if r := check(nil, &c); r.Success {
		t.Fatal("closed port reported up")
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/state.json"
	// v1 state file (map of endpoint key -> state) keeps its history
	os.WriteFile(path, []byte(`{"web_site":{"Results":[{"t":"2026-01-01T00:00:00Z","ok":true}]}}`), 0o600)
	m, _, _ := testServer(t)
	if err := m.load(path); err != nil || len(m.byKey["web_site"].Results) != 1 {
		t.Fatal("legacy load", err)
	}
	m.settings.AllowRegistration = true
	if err := m.save(); err != nil {
		t.Fatal(err)
	}
	m2 := newMonitor(&Config{})
	if err := m2.load(path); err != nil {
		t.Fatal(err)
	}
	if len(m2.eps) != 2 || len(m2.users) != 1 || !m2.users[0].Admin || !m2.settings.AllowRegistration || len(m2.byKey["web_site"].Results) != 1 {
		t.Fatalf("round trip lost data: %d eps, %+v", len(m2.eps), m2.users)
	}
}

func TestRefreshInterval(t *testing.T) {
	_, h, _ := testServer(t)
	if w := do(h, "GET", "/d/pub", "", nil); !strings.Contains(w.Body.String(), `http-equiv="refresh" content="30"`) {
		t.Fatal("default refresh missing")
	}
	w := do(h, "GET", "/d/pub?refresh=60", "", nil)
	if w.Code != 303 || w.Header().Get("Location") != "/d/pub" || !strings.Contains(w.Header().Get("Set-Cookie"), "refresh=60") {
		t.Fatal("set refresh", w.Code, w.Header())
	}
	if w := do(h, "GET", "/d/pub", "", map[string]string{"Cookie": "refresh=60"}); !strings.Contains(w.Body.String(), `content="60"`) {
		t.Fatal("cookie refresh not used")
	}
	if w := do(h, "GET", "/d/pub", "", map[string]string{"Cookie": "refresh=0"}); strings.Contains(w.Body.String(), `http-equiv="refresh"`) {
		t.Fatal("refresh off still reloads")
	}
	if w := do(h, "GET", "/d/pub?refresh=1", "", nil); w.Header().Get("Set-Cookie") != "" {
		t.Fatal("too-short interval accepted")
	}
}

func TestManageFromDashboard(t *testing.T) {
	m, h, _ := testServer(t)
	admin := loginAs(t, h, "admin", "hunter22")
	// The dashboard offers admin actions in place.
	if w := do(h, "GET", "/d/pub", "", admin); !strings.Contains(w.Body.String(), "/admin/monitors?new") {
		t.Fatal("no add-monitor action on dashboard")
	}
	// Only a URL is needed; name defaults to the host, a new group joins the dashboard, and we go back there.
	w := do(h, "POST", "/admin/monitors", "kind=http&url=https://new.example.com/x&group=fresh&back=/d/pub", admin)
	if w.Code != 303 || w.Header().Get("Location") != "/d/pub?ok=saved" {
		t.Fatal("redirect", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if m.byKey["fresh_new-example-com"] == nil {
		t.Fatal("name not derived from host", m.byKey)
	}
	if i := slices.IndexFunc(m.dashboards, func(d Dashboard) bool { return d.Slug == "pub" }); !slices.Contains(m.dashboards[i].Groups, "fresh") {
		t.Fatal("group not added to dashboard", m.dashboards[i].Groups)
	}
	if w := do(h, "POST", "/admin/monitors", "kind=http&url=https://x.example.com&back=//evil.com", admin); w.Header().Get("Location") != "/?ok=saved" {
		t.Fatal("open redirect via back", w.Header().Get("Location"))
	}
}

func TestManageInDialog(t *testing.T) {
	m, h, _ := testServer(t)
	admin := loginAs(t, h, "admin", "hunter22")
	dialog := map[string]string{"Cookie": admin["Cookie"], "HX-Request": "true", "HX-Target": "modal-body"}
	// Saved from the dialog: htmx is told where to go instead of a 303 its XHR would follow.
	w := do(h, "POST", "/admin/monitors", "kind=http&url=https://d.example.com&group=__new&new_group=Edge&back=/d/pub", dialog)
	if w.Code != 200 || w.Header().Get("HX-Location") != "/d/pub?ok=saved" || m.byKey["edge_d-example-com"] == nil {
		t.Fatal("dialog save", w.Code, w.Header(), m.byKey)
	}
	// A new push monitor shows its token next, inside the dialog.
	w = do(h, "POST", "/admin/monitors", "kind=push&name=nightly&group=jobs&heartbeat=25h", dialog)
	if loc := w.Header().Get("HX-Location"); !strings.Contains(loc, `"target":"#modal-body"`) {
		t.Fatal("push follow-up", w.Code, loc)
	}
	// A dashboard needs only a title; showing every monitor drops the group list; we land on it.
	w = do(h, "POST", "/admin/dashboards", "title=Ops+%26+Infra&scope=all&groups=jobs", admin)
	if i := slices.IndexFunc(m.dashboards, func(d Dashboard) bool { return d.Slug == "ops-infra" }); i < 0 || m.dashboards[i].Groups != nil || w.Header().Get("Location") != "/d/ops-infra?ok=saved" {
		t.Fatal("dashboard from title", m.dashboards, w.Header().Get("Location"))
	}
	if w := do(h, "GET", "/static/app.js", "", nil); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
		t.Fatal("static", w.Code, w.Header())
	}
}

func TestSafeNext(t *testing.T) {
	for _, bad := range []string{"//evil.com", "/\\evil.com", "/\t/evil.com", "/\n/evil.com", "https://evil.com", "evil.com", ""} {
		if got := safeNext(bad); got != "/" {
			t.Errorf("safeNext(%q) = %q, want /", bad, got)
		}
	}
	if got := safeNext("/d/ops?x=1"); got != "/d/ops?x=1" {
		t.Error(got)
	}
}

func TestPushErrorCapped(t *testing.T) {
	m, h, _ := testServer(t)
	p := "/api/v1/endpoints/jobs_cron-job/external?success=false&error=" + strings.Repeat("x", 5000)
	do(h, "POST", p, "", map[string]string{"Authorization": "Bearer " + pushToken})
	if r := m.byKey["jobs_cron-job"].Results; len(r) != 1 || len(r[0].Error) > 500 {
		t.Fatal(len(r[0].Error))
	}
}

// Editing a monitor while the scheduler runs must not race (run with -race).
func TestTickEditRace(t *testing.T) {
	m, h, _ := testServer(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	adm := loginAs(t, h, "admin", "hunter22")
	id := m.byKey["web_site"].ID
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 300 {
			do(h, "POST", "/admin/monitors", url.Values{"id": {id}, "kind": {"http"}, "name": {"site"}, "group": {"web"},
				"url": {srv.URL + "/" + strconv.Itoa(i)}}.Encode(), adm)
		}
	}()
	for range 300 {
		m.mu.Lock()
		for _, e := range m.eps {
			e.next = time.Time{}
			e.running = false
		}
		m.mu.Unlock()
		m.tick()
	}
	<-done
}

func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	_, h, _ := testServer(t)
	other, mine := loginAs(t, h, "admin", "hunter22"), loginAs(t, h, "admin", "hunter22")
	w := do(h, "POST", "/account", "current=hunter22&new=newpass99&new2=newpass99", mine)
	if w.Code != 303 {
		t.Fatal("change password", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/d/ops", "", other); w.Code != 303 {
		t.Fatal("old session still valid after password change", w.Code)
	}
	fresh := "session=" + w.Result().Cookies()[0].Value
	if w := do(h, "GET", "/d/ops", "", map[string]string{"Cookie": fresh}); w.Code != 200 {
		t.Fatal("changing browser should stay logged in", w.Code)
	}
}

func TestViewersDontSeeErrors(t *testing.T) {
	m, h, _ := testServer(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("viewpass1"), bcrypt.MinCost)
	m.edit(func() error { m.users = append(m.users, User{Name: "viewer", PasswordHash: string(hash)}); return nil })
	m.record(m.byKey["web_site"], Result{Time: time.Now(), Error: "dial tcp 10.0.0.5:443: refused"})
	for _, c := range []struct {
		user, pw string
		see      bool
	}{{"viewer", "viewpass1", false}, {"admin", "hunter22", true}} {
		body := do(h, "GET", "/d/ops", "", loginAs(t, h, c.user, c.pw)).Body.String()
		if got := strings.Contains(body, "10.0.0.5") || strings.Contains(body, "example.invalid"); got != c.see {
			t.Errorf("%s sees error/target = %v, want %v", c.user, got, c.see)
		}
	}
}

// The notifications list shows whether each channel's last alert or test got through.
func TestNotifierStatus(t *testing.T) {
	m, h, _ := testServer(t)
	code := 200
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
	defer ts.Close()
	adm := loginAs(t, h, "admin", "hunter22")
	m.notifiers = []Notifier{{ID: "n1", Name: "hook", Type: "webhook", URL: ts.URL}}
	if w := do(h, "GET", "/admin/notifications", "", adm); !strings.Contains(w.Body.String(), "not used yet") {
		t.Fatal("unused channel status missing")
	}
	code = 500
	do(h, "POST", "/admin/notifications", "id=n1&action=test", adm)
	if n := m.notifiers[0]; n.LastSent.IsZero() || n.LastError != "HTTP status 500" {
		t.Fatal("failed send not recorded", n)
	}
	if w := do(h, "GET", "/admin/notifications", "", adm); !strings.Contains(w.Body.String(), "failed just now") {
		t.Fatal("failed status not shown")
	}
	code = 200
	m.sendTo(m.notifiers[0], Event{Group: "g", Name: "n", Down: true})
	if w := do(h, "GET", "/admin/notifications", "", adm); m.notifiers[0].LastError != "" || !strings.Contains(w.Body.String(), "delivered just now") {
		t.Fatal("delivery not recorded", m.notifiers[0])
	}
}
