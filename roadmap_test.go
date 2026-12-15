package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAssertions(t *testing.T) {
	as, err := parseAssertions("status == 200\njson:data.items[1].name == b\njson:data.items.length() >= 2\nheader:Content-Type contains json\nbody !matches err(or)?\n# comment\nresponse_time < 50ms")
	if err != nil || len(as) != 6 {
		t.Fatal(as, err)
	}
	f := &facts{status: 200, body: []byte(`{"data":{"items":[{"name":"a"},{"name":"b"}]}}`), header: http.Header{"Content-Type": {"application/json"}}, duration: 80 * time.Millisecond}
	hard, soft := evalAll(as, f)
	if hard != "" || !strings.Contains(soft, "response_time") {
		t.Fatalf("hard %q soft %q", hard, soft)
	}
	f = &facts{status: 200, body: []byte(`{"data":{"items":[{"name":"a"}]}}`), header: f.header} // parsed JSON is cached per check
	if hard, _ := evalAll(as, f); hard == "" {
		t.Fatal("missing item passed")
	}
	for _, bad := range []string{"nope == 1", "json: == 1", "status ~ 1", "body matches (", "status =="} {
		if _, err := parseAssertions(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRecurringMaintenanceAcrossDST(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	// Sundays 01:00–03:00 Berlin time; 29 March 2026 the clocks jump from 02:00 to 03:00.
	n := Notice{Title: "patching", Maintenance: true, Repeat: "weekly", Days: []time.Weekday{time.Sunday}, Length: 2 * time.Hour,
		TZ: "Europe/Berlin", Start: time.Date(2026, 3, 1, 1, 0, 0, 0, berlin)}
	if err := n.validate(time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{
		{time.Date(2026, 3, 22, 0, 30, 0, 0, time.UTC), true},  // 01:30 CET
		{time.Date(2026, 3, 22, 2, 30, 0, 0, time.UTC), false}, // 03:30 CET
		{time.Date(2026, 3, 29, 0, 30, 0, 0, time.UTC), true},  // 01:30 CET, DST day
		{time.Date(2026, 3, 29, 1, 30, 0, 0, time.UTC), true},  // 03:30 CEST: still inside, the window is two real hours
		{time.Date(2026, 3, 29, 2, 30, 0, 0, time.UTC), false}, // 04:30 CEST
		{time.Date(2026, 4, 4, 23, 30, 0, 0, time.UTC), true},  // Sunday 01:30 CEST
		{time.Date(2026, 4, 5, 23, 30, 0, 0, time.UTC), false}, // Monday 01:30 CEST
		{time.Date(2026, 2, 22, 0, 30, 0, 0, time.UTC), false}, // before the first window
	} {
		if got := n.Active(tc.at); got != tc.want {
			t.Errorf("%s (%s): got %v", tc.at, tc.at.In(berlin), got)
		}
	}
	if next := n.next(time.Date(2026, 3, 23, 0, 0, 0, 0, time.UTC)); !next.Equal(time.Date(2026, 3, 29, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("next window", next)
	}
	bad := []Notice{
		{Title: "x", Maintenance: true, Repeat: "weekly", Length: time.Hour, Start: time.Now()},                                                   // no days
		{Title: "x", Maintenance: true, Repeat: "daily", Length: 25 * time.Hour, Start: time.Now()},                                               // too long
		{Title: "x", Repeat: "daily", Length: time.Hour, Start: time.Now()},                                                                       // incident repeating
		{Title: "x", Maintenance: true, Repeat: "daily", Length: time.Hour, Start: time.Now(), TZ: "Mars/Olympus"},                                // bad zone
		{Title: "x", Maintenance: true, Start: time.Now(), End: time.Now().Add(time.Hour), Updates: []NoticeUpdate{{Status: "bogus", Text: "x"}}}, // bad update
	}
	for i, b := range bad {
		if err := b.validate(time.Now()); err == nil {
			t.Errorf("bad notice %d accepted", i)
		}
	}
}

func TestInvertDegradedAndRetry(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(30 * time.Millisecond)
		}
		if r.URL.Path == "/bad" {
			w.WriteHeader(500)
		}
	}))
	defer ts.Close()
	inv := EndpointCfg{Name: "x", Group: "g", URL: ts.URL + "/bad", Invert: true}
	slow := EndpointCfg{Name: "y", Group: "g", URL: ts.URL + "/slow", MaxResponseTime: time.Millisecond}
	for _, c := range []*EndpointCfg{&inv, &slow} {
		if err := c.normalize(); err != nil {
			t.Fatal(err)
		}
	}
	if r := check(ts.Client(), &inv); !r.Success {
		t.Fatal("inverted failure should be up", r)
	}
	if r := check(ts.Client(), &slow); r.Success {
		t.Fatal("slow without degrade should be down", r)
	}
	slow.Degrade = true
	r := check(ts.Client(), &slow)
	if !r.Success || r.Warn == "" || statusOf(r) != "degraded" {
		t.Fatal("slow with degrade should be degraded", r)
	}

	m, _, alerts := testServer(t)
	e := m.byKey["web_site"]
	e.Interval, e.RetryInterval, e.Alert = time.Minute, 10*time.Second, &AlertCfg{FailureThreshold: 3, SuccessThreshold: 1, OnDegraded: true}
	if e.interval() != time.Minute {
		t.Fatal("healthy monitor should use its interval")
	}
	m.record(e, Result{Time: time.Now(), Error: "boom"})
	if e.interval() != 10*time.Second {
		t.Fatal("failing monitor should retry sooner", e.interval())
	}
	m.record(e, Result{Time: time.Now(), Success: true})
	for range 3 {
		m.record(e, Result{Time: time.Now(), Success: true, Warn: "slow"})
	}
	if len(*alerts) != 1 || !strings.Contains(strings.ToLower((*alerts)[0]), "degraded") {
		t.Fatal("degraded alert", *alerts)
	}
	m.record(e, Result{Time: time.Now(), Success: true})
	if len(*alerts) != 2 {
		t.Fatal("no longer degraded alert", *alerts)
	}
	_, sum := m.view(Dashboard{}, false)
	if sum.State() != "up" {
		t.Fatal(sum)
	}
}

func TestPushStartAndExitCode(t *testing.T) {
	m, h, _ := testServer(t)
	auth := map[string]string{"Authorization": "Bearer " + pushToken}
	e := m.byKey["jobs_cron-job"]
	if w := do(h, "POST", "/api/v1/endpoints/jobs_cron-job/start", "", auth); w.Code != 200 || e.Started.IsZero() {
		t.Fatal("start", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/api/v1/endpoints/jobs_cron-job/external?exit_code=2", "", auth); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if r := e.Results[len(e.Results)-1]; r.Success || !strings.Contains(r.Error, "exit code 2") {
		t.Fatal("exit code 2 should fail", r)
	}
	if w := do(h, "POST", "/api/v1/endpoints/jobs_cron-job/bogus", "", auth); w.Code != 404 {
		t.Fatal("unknown op", w.Code)
	}
	// A run that started and never finished is down after MaxResponseTime.
	e.MaxResponseTime = time.Minute
	do(h, "POST", "/api/v1/endpoints/jobs_cron-job/start", "", auth)
	m.checkHeartbeat(e, time.Now().Add(2*time.Minute))
	if r := e.Results[len(e.Results)-1]; r.Success || !strings.Contains(r.Error, "did not finish") {
		t.Fatal("stuck run not caught", r)
	}
}

func TestGroupMonitorAndRegions(t *testing.T) {
	m, _, _ := testServer(t)
	grp := &Endpoint{EndpointCfg: EndpointCfg{Name: "all", Group: "summary", URL: "group://web", MinUp: 1}}
	if r := m.groupResult(grp, &grp.EndpointCfg); !r.Success {
		t.Fatal("waiting members should not fail the group", r)
	}
	m.record(m.byKey["web_site"], Result{Time: time.Now(), Error: "down"})
	if r := m.groupResult(grp, &grp.EndpointCfg); r.Success {
		t.Fatal("group with every member down is up", r)
	}

	e := m.byKey["web_site"]
	cfg := e.EndpointCfg
	cfg.Regions, cfg.Quorum, cfg.Interval, cfg.Timeout = []string{"local", "eu", "us"}, 2, time.Minute, 10*time.Second
	now := time.Now()
	e.regional = map[string]Result{"eu": {Time: now, Success: true, Duration: 20 * time.Millisecond}, "us": {Time: now, Error: "timeout"}}
	if r := m.combine(e, &cfg, Result{Time: now, Success: true, Duration: 10 * time.Millisecond}, now); !r.Success || r.Duration != 15*time.Millisecond {
		t.Fatal("one region down of quorum 2 should be up", r)
	}
	e.regional["eu"] = Result{Time: now.Add(-time.Hour), Success: true} // stale counts as failed
	if r := m.combine(e, &cfg, Result{Time: now, Success: true}, now); r.Success || !strings.Contains(r.Error, "eu") {
		t.Fatal("two failing regions should be down", r)
	}
}

func TestHistoryStore(t *testing.T) {
	h, err := openHistory(filepath.Join(t.TempDir(), "h.db"), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	now := time.Now().Truncate(time.Second)
	var batch []histItem
	for i := range 10 {
		r := Result{Time: now.Add(time.Duration(i-10) * time.Minute), Success: i != 3, Duration: time.Duration(i+1) * time.Millisecond}
		if i == 3 {
			r.Error = "boom"
		}
		batch = append(batch, histItem{id: "m1", r: r})
	}
	batch = append(batch, histItem{id: "m1", r: Result{Time: now.Add(-7 * time.Minute)}, status: "down", msg: "boom"},
		histItem{id: "m1", r: Result{Time: now.Add(-6 * time.Minute)}, status: "up"})
	if err := h.write(batch); err != nil {
		t.Fatal(err)
	}
	if rs := h.raw("m1", now.Add(-time.Hour), 100); len(rs) != 10 || rs[3].Error != "boom" || !rs[0].Time.Before(rs[9].Time) {
		t.Fatal("raw", rs)
	}
	if up := h.uptime("m1", now.Add(-time.Hour)); up < 0.89 || up > 0.91 {
		t.Fatal("uptime", up)
	}
	if up := h.uptime("other", now.Add(-time.Hour)); up != -1 {
		t.Fatal("uptime without data", up)
	}
	bs := h.buckets("m1", now.Add(-48*time.Hour), 24*time.Hour)
	if n := func() (n int) {
		for _, b := range bs {
			n += b.N
		}
		return
	}(); n != 10 {
		t.Fatal("buckets", bs)
	}
	if cs := h.changes([]string{"m1"}, now.Add(-time.Hour), now, 10); len(cs) != 2 || cs[0].Status != "up" {
		t.Fatal("changes newest first", cs)
	}
	if p := h.percentile("m1", now.Add(-time.Hour), 0.95); p < 9*time.Millisecond {
		t.Fatal("p95", p)
	}
}

// apiToken makes a token with scope through the admin page and returns its bearer header.
func apiToken(t *testing.T, h http.Handler, adm map[string]string, scope string) map[string]string {
	t.Helper()
	w := do(h, "POST", "/admin/api", "action=token&name="+scope+"&scope="+scope+"&region=eu", adm)
	tok := regexp.MustCompile(`upb_[0-9a-f]+`).FindString(w.Body.String())
	if tok == "" {
		t.Fatal("no token", w.Code, w.Body.String())
	}
	return map[string]string{"Authorization": "Bearer " + tok}
}

func TestRESTAPI(t *testing.T) {
	m, h, _ := testServer(t)
	adm := loginAs(t, h, "admin", "hunter22")
	rw, ro := apiToken(t, h, adm, "write"), apiToken(t, h, adm, "read")
	js := func(hdr map[string]string) map[string]string {
		return map[string]string{"Authorization": hdr["Authorization"], "Content-Type": "application/json"}
	}
	body := `{"Name":"api","Group":"web","URL":"https://user:secret@api.example.com","Headers":"X-Key: k","Tags":["prod"]}`
	r := httptest.NewRequest("POST", "/api/v1/monitors", strings.NewReader(body))
	for k, v := range js(rw) {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var made apiMonitor
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &made) != nil || made.ID == "" || m.byKey["web_api"] == nil {
		t.Fatal("create", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/api/v1/monitors", body, js(ro)); w.Code != 403 {
		t.Fatal("read token wrote", w.Code)
	}
	w = do(h, "GET", "/api/v1/monitors/web_api", "", ro)
	if w.Code != 200 || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "X-Key") {
		t.Fatal("read token sees secrets", w.Body.String())
	}
	if w := do(h, "PUT", "/api/v1/monitors/"+made.ID, `{"Name":"api","Group":"web","URL":"https://api.example.com/v2"}`, js(rw)); w.Code != 200 || m.find(made.ID).URL != "https://api.example.com/v2" {
		t.Fatal("update", w.Code, w.Body.String())
	}
	if w := do(h, "PUT", "/api/v1/monitors/"+made.ID, `{"Name":"site","Group":"web","URL":"https://x.example.com"}`, js(rw)); w.Code != 400 {
		t.Fatal("duplicate name accepted", w.Code)
	}
	if w := do(h, "POST", "/api/v1/monitors", `{"Name":"x","Group":"g","URL":"https://x.example.com","Bogus":1}`, js(rw)); w.Code != 400 {
		t.Fatal("unknown field accepted", w.Code)
	}
	if w := do(h, "POST", "/api/v1/monitors/"+made.ID+"/pause", "", rw); w.Code != 200 || !m.find(made.ID).Paused {
		t.Fatal("pause", w.Code)
	}
	if w := do(h, "GET", "/api/v1/monitors/"+made.ID+"/results", "", ro); w.Code != 200 || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatal("results", w.Code, w.Body.String())
	}
	if w := do(h, "DELETE", "/api/v1/monitors/"+made.ID, "", rw); w.Code != 200 || m.find(made.ID) != nil {
		t.Fatal("delete", w.Code)
	}
	if w := do(h, "DELETE", "/api/v1/monitors/"+made.ID, "", rw); w.Code != 404 {
		t.Fatal("delete twice", w.Code)
	}
	// channels, dashboards, notices
	if w := do(h, "POST", "/api/v1/notifiers", `{"Name":"hook","Type":"webhook","URL":"https://hooks.example.com/x","Token":"tok"}`, js(rw)); w.Code != 201 || len(m.notifiers) != 1 {
		t.Fatal("notifier", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/notifiers", "", ro); strings.Contains(w.Body.String(), "hooks.example.com") {
		t.Fatal("read token sees channel URL", w.Body.String())
	}
	if w := do(h, "POST", "/api/v1/dashboards", `{"Slug":"pub","Title":"dup"}`, js(rw)); w.Code != 409 {
		t.Fatal("duplicate dashboard", w.Code)
	}
	if w := do(h, "POST", "/api/v1/dashboards", `{"Slug":"edge","Title":"Edge","Public":true,"Tags":["prod"]}`, js(rw)); w.Code != 201 {
		t.Fatal("dashboard", w.Code, w.Body.String())
	}
	w = do(h, "POST", "/api/v1/notices", `{"Title":"Slow logins","Body":"looking"}`, js(rw))
	var n Notice
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &n) != nil {
		t.Fatal("notice", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/api/v1/notices/"+n.ID+"/updates", `{"Status":"resolved","Text":"fixed"}`, js(rw)); w.Code != 201 || m.notices[0].End.IsZero() {
		t.Fatal("notice update", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/monitors", "", nil); w.Code != 401 {
		t.Fatal("no auth", w.Code)
	}
}

func TestManagedRefusesEdits(t *testing.T) {
	m, h, _ := testServer(t)
	m.managed = true
	adm := loginAs(t, h, "admin", "hunter22")
	rw := apiToken(t, h, adm, "write")
	if w := do(h, "POST", "/admin/monitors", "kind=http&url=https://new.example.com&group=web", adm); w.Code == 303 || m.byKey["web_new.example.com"] != nil {
		t.Fatal("managed monitor added from the form", w.Code)
	}
	if w := do(h, "POST", "/api/v1/monitors", `{"Name":"x","Group":"g","URL":"https://x.example.com"}`, map[string]string{"Authorization": rw["Authorization"]}); w.Code != 409 {
		t.Fatal("managed monitor added from the API", w.Code)
	}
	if w := do(h, "POST", "/admin/monitors", "action=pause&id="+m.eps[0].ID, adm); w.Code != 303 || !m.eps[0].Paused {
		t.Fatal("pausing should still work", w.Code)
	}
}

func TestSubscribers(t *testing.T) {
	m, h, _ := testServer(t)
	port, got := fakeSMTP(t)
	m.settings.URL, m.settings.SMTP = "https://status.acme.test", SMTP{Host: "localhost", Port: port, From: "alerts@acme.test"}
	if w := do(h, "POST", "/d/pub/subscribe", "email=a@b.test", nil); w.Code != 404 {
		t.Fatal("subscribing to a dashboard without subscriptions", w.Code)
	}
	m.dashboards[0].Subscribe = true
	if w := do(h, "GET", "/d/pub", "", nil); !strings.Contains(w.Body.String(), `action="/d/pub/subscribe"`) {
		t.Fatal("no subscribe form")
	}
	if w := do(h, "POST", "/d/pub/subscribe", "email=Fan+<fan@example.test>", nil); w.Code != 303 || len(m.subscribers) != 1 || m.subscribers[0].Confirmed {
		t.Fatal("subscribe", w.Code, m.subscribers)
	}
	msg := decodeQP(recvRaw(t, got))
	link := regexp.MustCompile(`/d/pub/subscribe\?s=(\w+)&(?:amp;)?t=(\w+)`).FindStringSubmatch(msg)
	if link == nil {
		t.Fatal("no confirm link", msg)
	}
	if w := do(h, "GET", "/d/pub/subscribe?s="+link[1]+"&t=wrong", "", nil); m.subscribers[0].Confirmed || w.Code != 303 {
		t.Fatal("confirmed with a wrong token")
	}
	do(h, "GET", "/d/pub/subscribe?s="+link[1]+"&t="+link[2], "", nil)
	if !m.subscribers[0].Confirmed {
		t.Fatal("not confirmed")
	}
	// Notices and outages of monitors the page shows reach confirmed subscribers, with a working unsubscribe link.
	m.tellSubscribers(Notice{Title: "DB upgrade", Body: "Read-only for 5 minutes", Maintenance: true, Start: time.Now(), End: time.Now().Add(time.Hour)}, "new")
	raw := recvRaw(t, got)
	unsub := regexp.MustCompile(`List-Unsubscribe: <https://status\.acme\.test(/unsubscribe\?s=\w+&t=\w+)>`).FindStringSubmatch(raw)
	if unsub == nil || !strings.Contains(decodeQP(raw), "DB upgrade") {
		t.Fatal("notice email", raw)
	}
	m.alertSubscribers(Event{Group: "jobs", Name: "cron-job", Down: true}) // not on the public page: nothing sent
	m.alertSubscribers(Event{Group: "web", Name: "site", Down: true, Error: "10.0.0.5 refused"})
	if msg := decodeQP(recvRaw(t, got)); !strings.Contains(msg, "site is down") || strings.Contains(msg, "10.0.0.5") {
		t.Fatal("outage email (must not leak the error)", msg)
	}
	if w := do(h, "POST", unsub[1], "List-Unsubscribe=One-Click", nil); w.Code != 200 || len(m.subscribers) != 0 {
		t.Fatal("one-click unsubscribe", w.Code, m.subscribers)
	}
	// rate limit
	for range 6 {
		do(h, "POST", "/d/pub/subscribe", "email=spam@example.test", nil)
	}
	if w := do(h, "POST", "/d/pub/subscribe", "email=spam2@example.test", nil); !strings.Contains(w.Header().Get("Location"), "Too+many") {
		t.Fatal("not rate limited", w.Header().Get("Location"))
	}
}

// recvRaw is recv without decoding, so headers stay intact.
func recvRaw(t *testing.T, got chan string) string {
	t.Helper()
	select {
	case msg := <-got:
		return msg
	case <-time.After(5 * time.Second):
		t.Fatal("no email sent")
	}
	return ""
}

// decodeQP returns the decoded text of every part of a raw email.
func decodeQP(raw string) string {
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return raw
	}
	_, params, _ := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	mr := multipart.NewReader(msg.Body, params["boundary"])
	var b strings.Builder
	for {
		p, err := mr.NextPart() // decodes quoted-printable itself
		if err != nil {
			return b.String()
		}
		io.Copy(&b, p)
	}
}

func TestPublicPages(t *testing.T) {
	m, h, _ := testServer(t)
	e := m.byKey["web_site"]
	m.record(e, Result{Time: time.Now().Add(-time.Hour), Error: "down"})
	m.record(e, Result{Time: time.Now(), Success: true, Duration: 12 * time.Millisecond})
	if w := do(h, "GET", "/m/web_site", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Response time") || strings.Contains(w.Body.String(), "ZgotmplZ") {
		t.Fatal("monitor page", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/m/jobs_cron-job", "", nil); w.Code != 303 {
		t.Fatal("private monitor page shown to anonymous", w.Code)
	}
	if w := do(h, "GET", "/m/nope", "", nil); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w := do(h, "GET", "/d/pub/report", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "MTTR") {
		t.Fatal("report", w.Code)
	}
	if w := do(h, "GET", "/d/pub/report?format=csv", "", nil); w.Code != 200 || !strings.HasPrefix(w.Body.String(), "group,monitor,uptime") {
		t.Fatal("csv", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/d/pub", "", map[string]string{"Accept-Language": "de-DE,de;q=0.9,en;q=0.5"}); !strings.Contains(w.Body.String(), "Alle Systeme") || !strings.Contains(w.Body.String(), `lang="de"`) {
		t.Fatal("german dashboard", w.Body.String())
	}
	// custom domain, CSS, footer, embedding
	m.dashboards[0].Domain, m.dashboards[0].CSS, m.dashboards[0].Footer, m.dashboards[0].Embed = "status.acme.test", "body{color:red}", "[Help](https://acme.test/help) <script>", true
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "status.acme.test"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `/d/pub/style.css?v=`) || !strings.Contains(w.Body.String(), `<a href="https://acme.test/help"`) || strings.Contains(w.Body.String(), "<script>") {
		t.Fatal("custom domain page", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors *") {
		t.Fatal("embed CSP", w.Header().Get("Content-Security-Policy"))
	}
	if w := do(h, "GET", "/d/pub/style.css", "", nil); w.Body.String() != "body{color:red}" {
		t.Fatal("css", w.Body.String())
	}
	if do(h, "GET", "/api/v1/domain-check?domain=status.acme.test", "", nil).Code != 200 || do(h, "GET", "/api/v1/domain-check?domain=evil.test", "", nil).Code != 404 {
		t.Fatal("domain check")
	}
	if w := do(h, "GET", "/d/ops", "", nil); w.Code != 303 || !strings.Contains(do(h, "GET", "/d/ops/style.css", "", nil).Header().Get("Location"), "login") {
		t.Fatal("private dashboard extras must need login")
	}
}

func TestBadgeTypes(t *testing.T) {
	m, h, _ := testServer(t)
	m.record(m.byKey["web_site"], Result{Time: time.Now(), Success: true, Duration: 42 * time.Millisecond})
	for q, want := range map[string]string{"?type=uptime&days=7": "100", "?type=response": "42ms", "?label=api": "api"} {
		if w := do(h, "GET", "/badge/web_site.svg"+q, "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", q, w.Code, w.Body.String())
		}
	}
}

func TestBulkCloneAndTags(t *testing.T) {
	m, h, _ := testServer(t)
	adm := loginAs(t, h, "admin", "hunter22")
	if w := do(h, "GET", "/admin/monitors?clone="+m.eps[0].ID, "", adm); w.Code != 200 || !strings.Contains(w.Body.String(), "site (copy)") {
		t.Fatal("clone form", w.Code)
	}
	form := url.Values{"kind": {"tls"}, "address": {"example.com"}, "group": {"web"}, "tags": {"prod, edge"}, "starttls": {""}}
	if w := do(h, "POST", "/admin/monitors", form.Encode(), adm); w.Code != 303 {
		t.Fatal("add tls monitor", w.Code, w.Body.String())
	}
	tlsMon := m.byKey["web_example-com"]
	if tlsMon == nil || tlsMon.Kind() != "tls" || !slices.Equal(tlsMon.Tags, []string{"prod", "edge"}) {
		t.Fatal("tls monitor", tlsMon)
	}
	if w := do(h, "GET", "/admin/monitors?tag=edge", "", adm); strings.Contains(w.Body.String(), ">site<") {
		t.Fatal("tag filter shows untagged monitors")
	}
	ids := url.Values{"action": {"bulk-pause"}, "ids": {m.eps[0].ID, tlsMon.ID}}
	if w := do(h, "POST", "/admin/monitors", ids.Encode(), adm); w.Code != 303 || !m.eps[0].Paused || !tlsMon.Paused {
		t.Fatal("bulk pause", w.Code)
	}
	ids.Set("action", "bulk-delete")
	n := len(m.eps)
	if do(h, "POST", "/admin/monitors", ids.Encode(), adm); len(m.eps) != n-2 {
		t.Fatal("bulk delete", len(m.eps))
	}
	steps := url.Values{"kind": {"steps"}, "name": {"login"}, "group": {"web"}, "steps": {"- url: https://api.example.com/login\n  extract: {tok: token}\n- url: https://api.example.com/me\n  headers: 'Authorization: Bearer ${tok}'\n"}}
	if w := do(h, "POST", "/admin/monitors", steps.Encode(), adm); w.Code != 303 || m.byKey["web_login"] == nil || len(m.byKey["web_login"].Steps) != 2 {
		t.Fatal("steps monitor", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/admin/monitors?id="+m.byKey["web_login"].ID, "", adm); w.Code != 200 || !strings.Contains(w.Body.String(), "extract:") {
		t.Fatal("steps form", w.Code)
	}
	steps.Set("steps", "- url: https://api.example.com/me\n  headers: 'X: ${undefined}'\n")
	steps.Set("name", "bad")
	if w := do(h, "POST", "/admin/monitors", steps.Encode(), adm); w.Code == 303 {
		t.Fatal("undefined variable accepted")
	}
}

// fakeTCP serves each connection with f on a local port.
func fakeTCP(t *testing.T, f func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); c.SetDeadline(time.Now().Add(5 * time.Second)); f(c) }()
		}
	}()
	return ln.Addr().String()
}

func TestProtocolChecks(t *testing.T) {
	redis := fakeTCP(t, func(c net.Conn) {
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "PING") {
				io.WriteString(c, "+PONG\r\n")
			} else if strings.HasPrefix(line, "AUTH") {
				io.WriteString(c, "-WRONGPASS invalid\r\n")
			}
		}
	})
	ssh := fakeTCP(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-OpenSSH_9.6\r\n") })
	notSSH := fakeTCP(t, func(c net.Conn) { io.WriteString(c, "220 smtp ready\r\n") })
	pg := fakeTCP(t, func(c net.Conn) {
		b := make([]byte, 8)
		io.ReadFull(c, b)
		c.Write([]byte{'N'})
		h := make([]byte, 4)
		io.ReadFull(c, h)
		io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(h))-4)
		c.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3}) // AuthenticationCleartextPassword
	})
	pgBusy := fakeTCP(t, func(c net.Conn) {
		b := make([]byte, 8)
		io.ReadFull(c, b)
		c.Write([]byte{'N'})
		h := make([]byte, 4)
		io.ReadFull(c, h)
		io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(h))-4)
		body := []byte("SFATAL\x00C53300\x00Msorry, too many clients already\x00\x00")
		c.Write(append([]byte{'E'}, binary.BigEndian.AppendUint32(nil, uint32(len(body)+4))...))
		c.Write(body)
	})
	mysql := fakeTCP(t, func(c net.Conn) {
		p := append([]byte{0x0a}, "8.0.36\x00"...)
		c.Write(append([]byte{byte(len(p)), 0, 0, 0}, p...))
	})
	mysqlBlocked := fakeTCP(t, func(c net.Conn) {
		p := append([]byte{0xff, 0x69, 0x04}, "#HY000Host is blocked"...)
		c.Write(append([]byte{byte(len(p)), 0, 0, 0}, p...))
	})
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 100)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udp.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Sec-WebSocket-Accept", base64.StdEncoding.EncodeToString(sum[:]))
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer ws.Close()

	for _, tc := range []struct {
		url, body, contains string
		want                bool
	}{
		{url: "redis://" + redis, want: true},
		{url: "redis://:pw@" + redis, want: false},
		{url: "ssh://" + ssh, want: true},
		{url: "ssh://" + ssh, contains: "OpenSSH", want: true},
		{url: "ssh://" + notSSH, want: false},
		{url: "postgres://app@" + pg + "/db", want: true},
		{url: "postgres://" + pgBusy, want: false},
		{url: "mysql://" + mysql, want: true},
		{url: "mysql://" + mysqlBlocked, want: false},
		{url: "udp://" + udp.LocalAddr().String(), body: "hi", contains: "echo:hi", want: true},
		{url: "udp://" + udp.LocalAddr().String(), body: "hex:6869", contains: "echo:hi", want: true},
		{url: "udp://" + udp.LocalAddr().String(), body: "hi", contains: "nope", want: false},
		{url: strings.Replace(ws.URL, "http", "ws", 1), want: true},
	} {
		c := EndpointCfg{Name: "x", Group: "g", URL: tc.url, Body: tc.body, BodyContains: tc.contains, Timeout: 2 * time.Second}
		if err := c.normalize(); err != nil {
			t.Fatal(tc.url, err)
		}
		if r := check(http.DefaultClient, &c); r.Success != tc.want {
			t.Errorf("%s: got %+v", tc.url, r)
		}
	}
}

func TestStepsCheck(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Write([]byte(`{"token":"abc123"}`))
		case "/me":
			if r.Header.Get("Authorization") != "Bearer abc123" {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{"id":7}`))
		}
	}))
	defer ts.Close()
	c := EndpointCfg{Name: "flow", Group: "g", Steps: []Step{
		{Name: "login", Method: "POST", URL: ts.URL + "/login", Extract: map[string]string{"tok": "token"}},
		{Name: "me", URL: ts.URL + "/me", Headers: "Authorization: Bearer ${tok}", Assert: []string{"json:id == 7"}},
	}}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	if r := check(ts.Client(), &c); !r.Success {
		t.Fatal(r)
	}
	c.Steps[1].Assert = []string{"json:id == 8"}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	if r := check(ts.Client(), &c); r.Success || !strings.Contains(r.Error, "me") {
		t.Fatal("failing step should name itself", r)
	}
}

func TestNotifierPayloads(t *testing.T) {
	var got []*http.Request
	var bodies []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, bodies = append(got, r), append(bodies, string(b))
	}))
	defer ts.Close()
	ev := Event{Group: "web", Name: "api", Down: true, Error: "timeout"}
	for _, n := range []Notifier{
		{Name: "t", Type: "teams", URL: ts.URL},
		{Name: "m", Type: "matrix", URL: ts.URL, Token: "tok", To: "!room:example.org"},
		{Name: "o", Type: "opsgenie", URL: ts.URL, Token: "key"},
		{Name: "h", Type: "homeassistant", URL: ts.URL, Token: "tok", To: "mobile_app_x"},
		{Name: "s", Type: "signal", URL: ts.URL, From: "+111", To: "+222, +333"},
		{Name: "z", Type: "zulip", URL: ts.URL, From: "bot@z.test", Token: "k", To: "ops/alerts"},
		{Name: "a", Type: "apprise", URL: ts.URL + "/notify", To: "mailto://x"},
		{Name: "w", Type: "webhook", URL: ts.URL, Template: `{"msg":{{json .Text}},"down":{{.Down}}}`},
	} {
		if err := n.validate(); err != nil {
			t.Fatal(n.Type, err)
		}
		if err := send(n, ev); err != nil {
			t.Fatal(n.Type, err)
		}
	}
	checks := []func(r *http.Request, b string) bool{
		func(r *http.Request, b string) bool { return strings.Contains(b, "AdaptiveCard") },
		func(r *http.Request, b string) bool {
			return r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/_matrix/client/v3/rooms/!room:example.org/send/") && r.Header.Get("Authorization") == "Bearer tok"
		},
		func(r *http.Request, b string) bool {
			return r.URL.Path == "/v2/alerts" && r.Header.Get("Authorization") == "GenieKey key"
		},
		func(r *http.Request, b string) bool { return r.URL.Path == "/api/services/notify/mobile_app_x" },
		func(r *http.Request, b string) bool { return strings.Contains(b, `"recipients":["+222","+333"]`) },
		func(r *http.Request, b string) bool {
			u, p, _ := r.BasicAuth()
			return u == "bot@z.test" && p == "k" && strings.Contains(b, "topic=alerts")
		},
		func(r *http.Request, b string) bool {
			return strings.Contains(b, `"type":"failure"`) && strings.Contains(b, `"urls":"mailto://x"`)
		},
		func(r *http.Request, b string) bool { return strings.HasSuffix(b, `,"down":true}`) },
	}
	for i, ok := range checks {
		if !ok(got[i], bodies[i]) {
			t.Errorf("payload %d: %s %s %s", i, got[i].Method, got[i].URL, bodies[i])
		}
	}
	ev.Down = false
	send(Notifier{Name: "o", Type: "opsgenie", URL: ts.URL, Token: "key"}, ev)
	if p := got[len(got)-1].URL.Path; p != "/v2/alerts/web/api/close" && !strings.HasSuffix(got[len(got)-1].URL.RawPath, "/close") {
		t.Errorf("opsgenie close: %s", got[len(got)-1].URL)
	}
	for _, bad := range []Notifier{
		{Name: "x", Type: "twilio", Token: "nope", To: "+1", From: "+2"},
		{Name: "x", Type: "zulip", URL: ts.URL, Token: "k", To: "s"},
		{Name: "x", Type: "pagerduty"},
	} {
		if err := bad.validate(); err == nil {
			t.Errorf("%s accepted without its fields", bad.Type)
		}
	}
}

func TestLiveEvents(t *testing.T) {
	m, h, _ := testServer(t)
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/d/pub/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(resp.Header)
	}
	r := bufio.NewReader(resp.Body)
	r.ReadString('\n') // retry
	m.record(m.byKey["web_site"], Result{Time: time.Now(), Success: true})
	done := make(chan string, 1)
	go func() {
		for {
			l, err := r.ReadString('\n')
			if err != nil || strings.HasPrefix(l, "event: change") {
				done <- l
				return
			}
		}
	}()
	select {
	case l := <-done:
		if !strings.HasPrefix(l, "event: change") {
			t.Fatal(l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no change event")
	}
	if w := do(h, "GET", "/d/ops/events", "", nil); w.Code != 303 {
		t.Fatal("private dashboard stream", w.Code)
	}
}

func TestI18nCatalogComplete(t *testing.T) {
	// Every language translates the same keys, so a page is never half translated.
	de := catalog["de"]
	for lang, c := range catalog {
		for k := range de {
			if _, ok := c[k]; !ok {
				t.Errorf("%s misses %q", lang, k)
			}
		}
		for k, v := range c {
			if strings.Count(k, "%d") != strings.Count(v, "%d") {
				t.Errorf("%s: %q has different placeholders", lang, k)
			}
		}
	}
	if trf("fr", "%d monitors are down", 3) != "3 moniteurs sont en panne" || tr("xx", "up") != "up" {
		t.Fatal("tr")
	}
}
