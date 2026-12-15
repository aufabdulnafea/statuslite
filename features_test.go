package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAlertRetry(t *testing.T) {
	m, _, _ := testServer(t)
	var calls atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(500)
		}
	}))
	defer ts.Close()
	retryDelays = []time.Duration{0}
	defer func() { retryDelays = nil }()
	n := Notifier{ID: "n1", Name: "hook", Type: "webhook", URL: ts.URL}
	if err := m.sendTo(n, Event{Group: "g", Name: "n", Down: true}); err != nil || calls.Load() != 2 {
		t.Fatal("alert not retried", err, calls.Load())
	}
	calls.Store(0)
	if err := m.sendTo(n, Event{Test: true}); err == nil || calls.Load() != 1 {
		t.Fatal("a test should report its first failure", err, calls.Load())
	}
}

func TestSettleAndReminders(t *testing.T) {
	m, h, alerts := testServer(t)
	adm := loginAs(t, h, "admin", "hunter22")
	e := m.byKey["web_site"]
	e.Alert = &AlertCfg{FailureThreshold: 1, SuccessThreshold: 1, Remind: time.Hour}
	t0 := time.Now()
	m.record(e, Result{Time: t0, Error: "x"})
	m.record(e, Result{Time: t0.Add(30 * time.Minute), Error: "x"})
	m.record(e, Result{Time: t0.Add(61 * time.Minute), Error: "x"})
	if len(*alerts) != 2 || !strings.Contains((*alerts)[1], "still DOWN") {
		t.Fatal("reminder", *alerts)
	}
	do(h, "POST", "/admin/monitors", "id="+e.ID+"&action=pause", adm)
	if len(*alerts) != 3 || !strings.Contains((*alerts)[2], "paused while down") || e.Alerting {
		t.Fatal("pausing a down monitor must close its alert", *alerts)
	}
}

func TestAlertChannels(t *testing.T) {
	m, _, _ := testServer(t)
	got := make(chan string, 2)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.URL.Path }))
	defer ts.Close()
	m.notifiers = []Notifier{{ID: "a", Type: "webhook", URL: ts.URL + "/a"}, {ID: "b", Type: "webhook", URL: ts.URL + "/b"}}
	m.broadcast(Event{Group: "g", Name: "n", Down: true, Channels: []string{"b"}})
	if p := <-got; p != "/b" {
		t.Fatal("sent to the wrong channel", p)
	}
	select {
	case p := <-got:
		t.Fatal("sent to an unpicked channel", p)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestMaintenanceAndUptime(t *testing.T) {
	m, h, alerts := testServer(t)
	e := m.byKey["web_site"]
	e.Alert = &AlertCfg{FailureThreshold: 1, SuccessThreshold: 1}
	now := time.Now()
	m.notices = []Notice{{ID: "x", Title: "DB upgrade", Maintenance: true, Groups: []string{"web"}, Start: now.Add(-time.Hour), End: now.Add(time.Hour)}}
	m.record(e, Result{Time: now, Error: "x"})
	m.record(e, Result{Time: now, Success: true})
	if len(*alerts) != 0 {
		t.Fatal("alert during maintenance", *alerts)
	}
	if up := e.uptime(now, 30); up != "50.00%" {
		t.Fatal("uptime", up)
	}
	body := do(h, "GET", "/d/pub", "", nil).Body.String()
	if !strings.Contains(body, "DB upgrade") || !strings.Contains(body, "maintenance now") {
		t.Fatal("maintenance not shown")
	}
	if w := do(h, "GET", "/d/pub/feed.xml", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "DB upgrade") {
		t.Fatal("feed", w.Code, w.Body.String())
	}
	m.notices = nil
	m.record(e, Result{Time: now, Error: "x"})
	if len(*alerts) != 1 {
		t.Fatal("no alert after maintenance", *alerts)
	}
}

func TestNoticeAdmin(t *testing.T) {
	m, h, _ := testServer(t)
	adm := loginAs(t, h, "admin", "hunter22")
	if w := do(h, "POST", "/admin/notices", "kind=maintenance&title=Work&scope=all", adm); w.Code != 400 {
		t.Fatal("maintenance without dates accepted", w.Code)
	}
	if w := do(h, "POST", "/admin/notices", "kind=incident&title=Slow+login&body=Looking&scope=all", adm); w.Code != 303 || len(m.notices) != 1 {
		t.Fatal("report incident", w.Code)
	}
	do(h, "POST", "/admin/notices", "id="+m.notices[0].ID+"&action=resolve", adm)
	if m.notices[0].End.IsZero() {
		t.Fatal("not resolved")
	}
	if body := do(h, "GET", "/admin/api", "", adm).Body.String(); !strings.Contains(body, "notices: resolve Slow login") {
		t.Fatal("audit log missing the change")
	}
}

func TestCheckOptions(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			b, _ := io.ReadAll(r.Body)
			w.Write([]byte(r.Method + " " + r.Header.Get("X-Key") + " " + string(b)))
		case "/moved":
			http.Redirect(w, r, "/echo", http.StatusFound)
		default:
			w.WriteHeader(204)
		}
	}))
	defer ts.Close()
	c := &http.Client{Transport: insecureTransport} // trusts the test cert
	for _, tc := range []struct {
		cfg  EndpointCfg
		want bool
	}{
		{EndpointCfg{URL: ts.URL + "/echo", Method: "POST", Headers: "X-Key: k1\n", Body: "hi", BodyContains: "POST k1 hi"}, true},
		{EndpointCfg{URL: ts.URL + "/echo", BodyExcludes: "GET"}, false},
		{EndpointCfg{URL: ts.URL + "/", Status: 2}, true},
		{EndpointCfg{URL: ts.URL + "/", Status: 200}, false},
		{EndpointCfg{URL: ts.URL + "/moved", Status: 302, NoRedirects: true}, true},
		{EndpointCfg{URL: ts.URL + "/", Status: 2, CertDays: 365 * 100}, false}, // the test cert expires within a century
		{EndpointCfg{URL: "dns://localhost"}, true},
		{EndpointCfg{URL: "dns://no-such-host.invalid"}, false},
	} {
		tc.cfg.Timeout = 2 * time.Second
		if r := check(c, &tc.cfg); r.Success != tc.want {
			t.Errorf("%+v: got %+v", tc.cfg, r)
		}
	}
	if (&EndpointCfg{Name: "x", Group: "g", URL: "http://a", Headers: "no colon"}).normalize() == nil {
		t.Error("bad header accepted")
	}
}

func TestBlockPrivate(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	blockPrivate.Store(true)
	defer blockPrivate.Store(false)
	r := check(&http.Client{Transport: transport(false)}, &EndpointCfg{URL: ts.URL, Status: 200, Timeout: time.Second})
	if r.Success || !strings.Contains(r.Error, "private address") {
		t.Fatal("loopback not blocked", r)
	}
	if err := send(Notifier{Type: "webhook", URL: ts.URL}, Event{Test: true}); err == nil {
		t.Fatal("webhook to loopback not blocked")
	}
}

func TestAPITokenConfigAndMetrics(t *testing.T) {
	m, h, _ := testServer(t)
	adm := loginAs(t, h, "admin", "hunter22")
	if w := do(h, "GET", "/api/v1/config", "", nil); w.Code != 401 {
		t.Fatal("config without auth", w.Code)
	}
	w := do(h, "POST", "/admin/api", "action=token&name=ci", adm)
	tok := regexp.MustCompile(`upb_[0-9a-f]+`).FindString(w.Body.String())
	if tok == "" || len(m.tokens) != 1 || m.tokens[0].Hash == tok {
		t.Fatal("token not made (or stored in clear)", w.Code)
	}
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	w = do(h, "GET", "/api/v1/config", "", bearer)
	var x export
	if err := json.Unmarshal(w.Body.Bytes(), &x); err != nil || len(x.Monitors) != 2 {
		t.Fatal("export", err, w.Body.String())
	}
	m.record(m.byKey["web_site"], Result{Time: time.Now(), Success: true})
	x.Monitors = x.Monitors[:1] // drop the push monitor
	b, _ := json.Marshal(x)
	if w := do(h, "PUT", "/api/v1/config", string(b), bearer); w.Code != 200 || len(m.eps) != 1 || len(m.eps[0].Results) != 1 {
		t.Fatal("import (keeping history)", w.Code, w.Body.String())
	}
	if w := do(h, "PUT", "/api/v1/config", `{"monitors":[{"Name":"x","Group":"g","URL":"ftp://x"}]}`, bearer); w.Code != 400 || len(m.eps) != 1 {
		t.Fatal("bad import accepted", w.Code)
	}
	if w := do(h, "GET", "/metrics", "", bearer); !strings.Contains(w.Body.String(), `upbeat_up{group="web",name="site",kind="http"} 1`) {
		t.Fatal("metrics", w.Body.String())
	}
	do(h, "POST", "/admin/api", "action=revoke&id="+m.tokens[0].ID, adm)
	if w := do(h, "GET", "/metrics", "", bearer); w.Code != 401 {
		t.Fatal("revoked token works", w.Code)
	}
}

func TestBadgeAndStatus(t *testing.T) {
	m, h, _ := testServer(t)
	m.record(m.byKey["web_site"], Result{Time: time.Now(), Success: true})
	if w := do(h, "GET", "/badge/web_site.svg", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "up · 100.00%") {
		t.Fatal("badge", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/badge/jobs_cron-job.svg", "", nil); w.Code != 404 {
		t.Fatal("badge of a private monitor", w.Code)
	}
	w := do(h, "GET", "/api/v1/status/pub", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"Status":"up"`) || strings.Contains(w.Body.String(), "example.invalid") {
		t.Fatal("status json", w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/status/ops", "", nil); w.Code != 303 {
		t.Fatal("private dashboard json", w.Code)
	}
}

func TestLogoutEverywhere(t *testing.T) {
	_, h, _ := testServer(t)
	a, b := loginAs(t, h, "admin", "hunter22"), loginAs(t, h, "admin", "hunter22")
	w := do(h, "POST", "/account", "action=logout-all&current=hunter22", a)
	if w.Code != 303 {
		t.Fatal("logout-all", w.Code)
	}
	a = map[string]string{"Cookie": "session=" + w.Result().Cookies()[0].Value}
	if do(h, "GET", "/d/ops", "", b).Code != 303 || do(h, "GET", "/d/ops", "", a).Code != 200 {
		t.Fatal("other session should be out, this one in")
	}
}

func TestPushGET(t *testing.T) {
	m, h, _ := testServer(t)
	w := do(h, "GET", "/api/v1/endpoints/jobs_cron-job/external?"+url.Values{"success": {"true"}}.Encode(), "", map[string]string{"Authorization": "Bearer " + pushToken})
	if w.Code != 200 || len(m.byKey["jobs_cron-job"].Results) != 1 {
		t.Fatal("push by GET", w.Code)
	}
}

func TestEveryAdminPageRenders(t *testing.T) {
	m, h, _ := testServer(t)
	adm := loginAs(t, h, "admin", "hunter22")
	m.notices = []Notice{{ID: "n1", Title: "t", Start: time.Now()}}
	for _, p := range []string{"monitors", "monitors?new", "monitors?id=" + m.eps[0].ID, "monitors?new&kind=dns", "dashboards?id=pub",
		"notifications", "users", "settings", "notices", "notices?new", "notices?new&kind=maintenance", "notices?id=n1", "api"} {
		if w := do(h, "GET", "/admin/"+p, "", adm); w.Code != 200 || strings.Contains(w.Body.String(), "ZgotmplZ") {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := do(h, "POST", "/admin/monitors", "kind=dns&hostname=localhost&group=web", adm); w.Code != 303 || m.byKey["web_localhost"] == nil {
		t.Fatal("add dns monitor", w.Code, w.Body.String())
	}
}
