package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// admin serves /admin/{section}: GET shows the list (and a form with ?id= or ?new), POST runs form "action".
func (s *server) admin(w http.ResponseWriter, r *http.Request) {
	u := s.user(r)
	if u == nil {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusSeeOther)
		return
	}
	if !u.Admin {
		s.render(w, r, http.StatusForbidden, "error", page{Title: "Admins only", Error: "Your account can view dashboards but not change settings.", User: u})
		return
	}
	sec := r.PathValue("section")
	p := page{Title: "Manage", User: u, Section: sec, NotifTypes: notifTypes}
	if b := r.FormValue("back"); b != "" {
		p.Back = safeNext(b)
	}
	var err error
	done := "saved"
	if r.Method == http.MethodPost {
		what := s.describe(sec, r) // before a delete removes the name
		switch sec {
		case "monitors":
			done, err = s.postMonitor(r, &p)
		case "dashboards":
			done, err = s.postDashboard(r, &p)
		case "notifications":
			done, err = s.postNotifier(r, &p)
		case "users":
			done, err = s.postUser(r, u)
		case "settings":
			done, err = s.postSettings(r, u, &p)
		case "notices":
			done, err = s.postNotice(r, &p)
		case "api":
			done, err = s.postAPI(r, &p)
		default:
			http.NotFound(w, r)
			return
		}
		if err == nil && (done != "" || p.NewToken != "") {
			s.m.logAudit(u.Name, what)
		}
		if err == nil && done != "" {
			to := cmp(p.Next, cmp(p.Back, r.URL.Path))
			sep := map[bool]string{true: "&", false: "?"}[strings.Contains(to, "?")]
			to += sep + "ok=" + done
			if r.Header.Get("HX-Target") != "modal-body" {
				http.Redirect(w, r, to, http.StatusSeeOther)
				return
			}
			// Sent from the form dialog: htmx loads the result into the page, or the next form into the dialog.
			loc := to
			if strings.HasPrefix(p.Next, "/admin/") {
				b, _ := json.Marshal(map[string]string{"path": to, "target": "#modal-body", "select": "#form", "swap": "innerHTML ignoreTitle:true", "push": "false"})
				loc = string(b)
			}
			w.Header().Set("HX-Location", loc)
			return
		}
		if err != nil {
			p.Error = err.Error()
		}
	} else if !slices.Contains([]string{"monitors", "dashboards", "notifications", "users", "settings", "notices", "api"}, sec) || !s.loadForm(r, &p) {
		http.NotFound(w, r)
		return
	}
	s.fillAdmin(r, &p)
	code := http.StatusOK
	if err != nil {
		code = http.StatusBadRequest
	}
	s.render(w, r, code, "admin", p)
}

// describe says what an admin form post did, for the audit log.
func (s *server) describe(sec string, r *http.Request) string {
	what := cmp(r.FormValue("name"), cmp(r.FormValue("title"), r.FormValue("slug")))
	if id := r.FormValue("id"); what == "" && id != "" {
		s.m.mu.Lock()
		if e := s.m.find(id); e != nil {
			what = e.Group + "/" + e.Name
		} else if i := slices.IndexFunc(s.m.notifiers, func(n Notifier) bool { return n.ID == id }); i >= 0 {
			what = s.m.notifiers[i].Name
		} else if i := slices.IndexFunc(s.m.notices, func(n Notice) bool { return n.ID == id }); i >= 0 {
			what = s.m.notices[i].Title
		} else if i := slices.IndexFunc(s.m.tokens, func(t APIToken) bool { return t.ID == id }); i >= 0 {
			what = "token " + s.m.tokens[i].Name
		}
		s.m.mu.Unlock()
	}
	what = cmp(what, r.FormValue("orig"))
	return strings.TrimSpace(sec + ": " + cmp(r.FormValue("action"), "save") + " " + what)
}

func cmp(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// loadForm fills the edit form for GET ?new or ?id=; false when the id is unknown.
func (s *server) loadForm(r *http.Request, p *page) bool {
	q := r.URL.Query()
	id, isNew := q.Get("id"), q.Has("new") || q.Has("clone")
	if id == "" && !isNew {
		return true
	}
	p.Form = true
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	switch p.Section {
	case "monitors":
		p.Kind = cmp(q.Get("kind"), "http")
		p.Mon = EndpointCfg{Group: q.Get("group"), Interval: time.Minute, Timeout: 10 * time.Second, Status: 200, Heartbeat: 25 * time.Hour, Alert: &AlertCfg{FailureThreshold: 3, SuccessThreshold: 2}, CertDays: 14}
		for _, n := range s.m.notifiers {
			if n.Default {
				p.Mon.Alert.Channels = append(p.Mon.Alert.Channels, n.ID)
			}
		}
		if src := s.m.find(q.Get("clone")); src != nil { // "Duplicate": same settings, new name and token
			p.Mon, p.Kind = src.EndpointCfg, src.Kind()
			p.Mon.ID, p.Mon.Name, p.Mon.Token = "", src.Name+" (copy)", ""
			if p.Mon.Alert != nil {
				a := *p.Mon.Alert
				a.Channels = slices.Clone(a.Channels)
				p.Mon.Alert = &a
			}
			return true
		}
		if isNew {
			return true
		}
		e := s.m.find(id)
		if e == nil {
			return false
		}
		p.Mon, p.Kind = e.EndpointCfg, e.Kind()
	case "dashboards":
		p.Dash = Dashboard{Public: true}
		if isNew {
			return true
		}
		i := slices.IndexFunc(s.m.dashboards, func(d Dashboard) bool { return d.Slug == id })
		if i < 0 {
			return false
		}
		p.Dash, p.OrigSlug = s.m.dashboards[i], id
	case "notifications":
		p.Notif = Notifier{Type: cmp(q.Get("type"), "ntfy")}
		if isNew {
			return true
		}
		i := slices.IndexFunc(s.m.notifiers, func(n Notifier) bool { return n.ID == id })
		if i < 0 {
			return false
		}
		p.Notif = s.m.notifiers[i]
	case "notices":
		p.Notice = Notice{Start: time.Now().UTC().Truncate(time.Minute), Maintenance: q.Get("kind") == "maintenance", Announce: q.Get("kind") == "announcement"}
		if isNew {
			return true
		}
		i := slices.IndexFunc(s.m.notices, func(n Notice) bool { return n.ID == id })
		if i < 0 {
			return false
		}
		p.Notice = s.m.notices[i]
	default:
		return false
	}
	return true
}

// fillAdmin adds the list data every admin page shows.
func (s *server) fillAdmin(r *http.Request, p *page) {
	if p.Section == "monitors" {
		var d Dashboard
		if t := r.URL.Query().Get("tag"); t != "" && !p.Form {
			d.Tags, p.Query = []string{t}, t
		}
		p.Monitors, _ = s.m.view(d, true)
		if p.Kind == "push" && p.Mon.Name != "" {
			scheme := map[bool]string{true: "https", false: "http"}[s.https(r)]
			p.PushURL = scheme + "://" + r.Host + "/api/v1/endpoints/" + key(p.Mon.Group, p.Mon.Name) + "/external"
		}
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	p.Dashboards = nil
	for _, d := range s.m.dashboards {
		p.Dashboards = append(p.Dashboards, dashView{Dashboard: d})
	}
	p.AllGroups = s.m.groups()
	if p.Section == "monitors" { // the group picker always offers the monitor's own group
		if g := cmp(p.Mon.Group, "General"); !slices.Contains(p.AllGroups, g) {
			p.AllGroups = append(p.AllGroups, g)
		}
	}
	for _, g := range append(slices.Clone(p.Dash.Groups), p.Notice.Groups...) { // keep groups that have no monitors yet
		if !slices.Contains(p.AllGroups, g) {
			p.AllGroups = append(p.AllGroups, g)
		}
	}
	if p.Section == "notices" {
		now := time.Now()
		for _, n := range slices.Backward(s.m.notices) {
			p.Notices = append(p.Notices, newNoticeView(n, now))
		}
	}
	p.Tokens = slices.Clone(s.m.tokens)
	p.Query = strings.TrimSpace(r.URL.Query().Get("q"))
	for _, a := range slices.Backward(s.m.audit) {
		if p.Query == "" || strings.Contains(strings.ToLower(a.User+" "+a.Action), strings.ToLower(p.Query)) {
			p.Audit = append(p.Audit, a)
		}
	}
	p.Notifiers = slices.Clone(s.m.notifiers)
	p.Users = slices.Clone(s.m.users)
	if p.Settings.Title == "" { // postSettings keeps what was typed when saving failed
		p.Settings = s.m.settings
	}
}

// postSettings saves the site name, its public address and the mail server; "testmail" also sends a test.
func (s *server) postSettings(r *http.Request, me *User, p *page) (string, error) {
	f := func(k string) string { return strings.TrimSpace(r.FormValue(k)) }
	port, _ := strconv.Atoi(f("smtp_port"))
	c := SMTP{Host: f("smtp_host"), Port: port, User: f("smtp_user"), Pass: r.FormValue("smtp_pass"), From: f("smtp_from")}
	if c.Host != "" && c.Port == 0 {
		c.Port = 587
	}
	s.m.mu.Lock()
	st := s.m.settings
	s.m.mu.Unlock()
	st.Title, st.URL = cmp(f("title"), "Upbeat"), f("url")
	if c.Host == "" {
		c = SMTP{} // no host: email off, saved password forgotten
	} else if c.Pass == "" {
		c.Pass = st.SMTP.Pass // the password is never shown again: blank keeps it
	}
	st.SMTP = c
	st.BlockPrivate = r.FormValue("block_private") != ""
	p.Settings = st
	addr, err := siteURL(st.URL)
	if err == nil {
		err = c.validate()
	}
	if err != nil {
		return "", err
	}
	if err := s.m.edit(func() error {
		s.m.settings.Title, s.m.settings.URL, s.m.settings.SMTP, s.m.settings.BlockPrivate = st.Title, addr, c, st.BlockPrivate
		blockPrivate.Store(st.BlockPrivate)
		return nil
	}); err != nil || r.FormValue("action") != "testmail" {
		return "saved", err
	}
	to := cmp(f("test_to"), me.Email)
	if to == "" {
		return "", errors.New("Saved. To send a test, enter an address under \"Send test to\".")
	}
	if err := s.m.mail(to, testEmail()); err != nil {
		return "", fmt.Errorf("Saved, but the test email to %s failed: %v", to, err)
	}
	return "mail", nil
}

func (s *server) postMonitor(r *http.Request, p *page) (string, error) {
	id := r.FormValue("id")
	switch r.FormValue("action") {
	case "delete":
		if s.m.isManaged() {
			return "", errManaged
		}
		return "deleted", s.m.edit(func() error {
			s.m.deleteMonitor(id)
			return nil
		})
	case "pause":
		return "saved", s.m.edit(func() error {
			if e := s.m.find(id); e != nil {
				s.m.setPaused(e, !e.Paused)
			}
			return nil
		})
	case "bulk-pause", "bulk-resume", "bulk-delete":
		ids := r.PostForm["ids"]
		if len(ids) == 0 {
			return "", errors.New("tick the monitors to change first")
		}
		act := strings.TrimPrefix(r.FormValue("action"), "bulk-")
		if act == "delete" && s.m.isManaged() {
			return "", errManaged
		}
		return map[bool]string{true: "deleted", false: "saved"}[act == "delete"], s.m.edit(func() error {
			for _, id := range ids {
				if act == "delete" {
					s.m.deleteMonitor(id)
				} else if e := s.m.find(id); e != nil {
					s.m.setPaused(e, act == "pause")
				}
			}
			return nil
		})
	}
	c, err := parseMonitor(r)
	p.Form, p.Mon, p.Kind = true, c, r.FormValue("kind")
	if err != nil {
		return "", err
	}
	if s.m.isManaged() {
		return "", errManaged
	}
	return "saved", s.m.edit(func() error {
		isNew := c.ID == "" || s.m.find(c.ID) == nil
		id, err := s.m.putMonitor(c)
		if err != nil {
			return err
		}
		c.ID = id
		if isNew && c.Kind() == "push" { // show the new token and curl command next
			p.Next = "/admin/monitors?id=" + c.ID
			if p.Back != "" {
				p.Next += "&back=" + url.QueryEscape(p.Back)
			}
		}
		// Added from a dashboard that lists its groups: make sure the monitor shows up there.
		if slug, ok := strings.CutPrefix(p.Back, "/d/"); ok {
			for i := range s.m.dashboards {
				if d := &s.m.dashboards[i]; d.Slug == slug && len(d.Groups) > 0 && !slices.Contains(d.Groups, c.Group) {
					d.Groups = append(d.Groups, c.Group)
				}
			}
		}
		s.m.reindex()
		return nil
	})
}

// putMonitor adds c, or replaces the monitor with c's ID, and returns its ID. c must be normalized. mu must be held.
func (m *Monitor) putMonitor(c EndpointCfg) (string, error) {
	if e := m.byKey[key(c.Group, c.Name)]; e != nil && e.ID != c.ID {
		return "", fmt.Errorf("a monitor named %q already exists in group %q", c.Name, c.Group)
	}
	if c.Alert != nil {
		for _, ch := range c.Alert.Channels {
			if !slices.ContainsFunc(m.notifiers, func(n Notifier) bool { return n.ID == ch }) {
				return "", fmt.Errorf("no alert channel %q", ch)
			}
		}
	}
	if e := m.find(c.ID); e != nil && c.ID != "" {
		switch {
		case e.Kind() != c.Kind():
			m.settle(e, "was changed while down")
			e.state = state{}
		case c.Paused && !e.Paused:
			m.settle(e, "was paused while down")
		case c.Alert == nil:
			m.settle(e, "had its alerts turned off while down")
		}
		e.EndpointCfg, e.next = c, time.Time{}
	} else {
		c.ID = newID()
		m.eps = append(m.eps, &Endpoint{EndpointCfg: c, added: time.Now()})
	}
	m.reindex()
	return c.ID, nil
}

// deleteMonitor removes the monitor with this ID and its history. mu must be held.
func (m *Monitor) deleteMonitor(id string) bool {
	e := m.find(id)
	if e == nil {
		return false
	}
	m.settle(e, "was deleted while down")
	m.eps = slices.DeleteFunc(m.eps, func(x *Endpoint) bool { return x == e })
	m.hist.forget(id)
	m.reindex()
	return true
}

// setPaused pauses or resumes e. mu must be held.
func (m *Monitor) setPaused(e *Endpoint, paused bool) {
	if paused == e.Paused {
		return
	}
	if paused {
		m.settle(e, "was paused while down")
	}
	e.Paused, e.next, e.Started = paused, time.Time{}, time.Time{}
	e.added = time.Now() // a resumed push monitor gets a fresh heartbeat window
}

func parseMonitor(r *http.Request) (EndpointCfg, error) {
	f := r.PostForm
	c := EndpointCfg{ID: f.Get("id"), Name: f.Get("name"), Group: f.Get("group"), BodyContains: f.Get("body_contains"),
		BodyExcludes: f.Get("body_excludes"), Method: f.Get("method"), Headers: strings.TrimSpace(f.Get("headers")), Body: f.Get("body"),
		Insecure: f.Get("insecure") != "", NoRedirects: f.Get("no_redirects") != "",
		Token: strings.TrimSpace(f.Get("token")), Paused: f.Get("paused") != ""}
	var errs []error
	dur := func(k, label string) time.Duration {
		v := strings.TrimSpace(f.Get(k))
		if v == "" {
			return 0
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			errs = append(errs, fmt.Errorf("%s: %q is not a duration like 30s, 5m or 1h", label, v))
		}
		return d
	}
	num := func(k string) int { n, _ := strconv.Atoi(strings.TrimSpace(f.Get(k))); return n }
	lines := func(k string) []string {
		var out []string
		for l := range strings.Lines(f.Get(k)) {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, l)
			}
		}
		return out
	}
	list := func(k string) []string {
		var out []string
		for _, v := range strings.Split(f.Get(k), ",") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	kind := f.Get("kind")
	switch kind {
	case "http", "steps":
		if kind == "http" {
			c.URL = strings.TrimSpace(f.Get("url"))
		} else if err := yaml.Unmarshal([]byte(f.Get("steps")), &c.Steps); err != nil || len(c.Steps) == 0 {
			errs = append(errs, errors.New("steps: give a YAML list of requests, each with at least a url"))
		}
		c.CertDays, c.Assert = num("cert_days"), lines("assert")
		c.Proxy, c.ClientCert, c.ClientKey = strings.TrimSpace(f.Get("proxy")), strings.TrimSpace(f.Get("client_cert")), strings.TrimSpace(f.Get("client_key"))
		if tu := strings.TrimSpace(f.Get("oauth_token_url")); tu != "" {
			c.OAuth = &OAuth{TokenURL: tu, ClientID: strings.TrimSpace(f.Get("oauth_client_id")), ClientSecret: f.Get("oauth_client_secret"), Scopes: strings.TrimSpace(f.Get("oauth_scopes"))}
		}
		st := strings.ToLower(strings.TrimSpace(f.Get("status")))
		if class, ok := strings.CutSuffix(st, "xx"); ok { // "2xx" is stored as 2
			st = class
		}
		var err error
		if c.Status, err = strconv.Atoi(cmp(st, "0")); err != nil {
			errs = append(errs, fmt.Errorf("expected status: %q is not a code like 200 or 2xx", st))
		}
	case "ws", "redis", "postgres", "mysql": // full URLs, they can carry a password or database
		c.URL = strings.TrimSpace(f.Get("url_" + kind))
		if !strings.Contains(c.URL, "://") {
			c.URL = kind + "://" + c.URL
		}
	case "tcp", "dns", "ping", "tls", "udp", "ssh", "docker", "group":
		a := strings.TrimSpace(cmp(f.Get("address"), cmp(f.Get("host"), f.Get("hostname"))))
		if _, rest, ok := strings.Cut(a, "://"); ok {
			a = rest
		}
		c.URL = kind + "://" + a
		c.DNSType, c.StartTLS, c.MinUp = f.Get("dns_type"), f.Get("starttls"), num("min_up")
		if kind == "udp" {
			c.Body, c.BodyContains = f.Get("payload"), f.Get("udp_expect")
		}
	case "push":
		c.Heartbeat = dur("heartbeat", "Heartbeat")
		if c.Token == "" {
			c.Token = newToken()
		}
	default:
		return c, errors.New("pick a monitor type")
	}
	c.Tags = list("tags")
	if c.Kind() != "push" {
		c.Interval, c.Timeout, c.MaxResponseTime = dur("interval", "Interval"), dur("timeout", "Timeout"), dur("max_response_time", "Max response time")
		c.RetryInterval, c.Invert = dur("retry_interval", "Retry every"), f.Get("invert") != ""
		c.Degrade, c.DomainDays, c.Resolver = f.Get("degrade") != "", num("domain_days"), strings.TrimSpace(f.Get("resolver"))
		c.IPVersion, c.Regions, c.Quorum = num("ip_version"), list("regions"), num("quorum")
	} else {
		c.MaxResponseTime = dur("max_runtime", "Max run time")
	}
	if f.Get("alert") != "" {
		c.Alert = &AlertCfg{FailureThreshold: num("failure_threshold"), SuccessThreshold: num("success_threshold"),
			Remind: dur("remind", "Remind every"), Channels: f["channels"], NoResolved: f.Get("no_resolved") != "", Description: f.Get("alert_description"),
			OnDegraded: f.Get("on_degraded") != ""}
	}
	if strings.TrimSpace(c.Name) == "" && c.Kind() != "push" {
		c.Name = c.host()
		if c.Name == "" {
			_, c.Name, _ = strings.Cut(c.URL, "://") // docker container, group
		}
	}
	if c.Group == "__new" { // "New group…" in the picker
		c.Group = strings.TrimSpace(f.Get("new_group"))
	}
	if strings.TrimSpace(c.Group) == "" {
		c.Group = "General"
	}
	if err := errors.Join(errs...); err != nil {
		return c, err
	}
	return c, c.normalize()
}

func (s *server) postDashboard(r *http.Request, p *page) (string, error) {
	if s.m.isManaged() {
		return "", errManaged
	}
	orig := r.FormValue("orig")
	if r.FormValue("action") == "delete" {
		return "deleted", s.m.edit(func() error {
			s.m.dashboards = slices.DeleteFunc(s.m.dashboards, func(d Dashboard) bool { return d.Slug == orig })
			return nil
		})
	}
	d := Dashboard{Slug: strings.ToLower(strings.TrimSpace(r.FormValue("slug"))), Title: strings.TrimSpace(r.FormValue("title")),
		Description: strings.TrimSpace(r.FormValue("description")), Public: r.FormValue("public") != "", Groups: r.PostForm["groups"],
		Logo: strings.TrimSpace(r.FormValue("logo")), Link: strings.TrimSpace(r.FormValue("link")),
		DailyBars: r.FormValue("daily_bars") != "", Subscribe: r.FormValue("subscribe") != "", Embed: r.FormValue("embed") != "",
		Domain: strings.ToLower(strings.TrimSpace(r.FormValue("domain"))), Lang: r.FormValue("lang"), Footer: strings.TrimSpace(r.FormValue("footer")),
		CSS: r.FormValue("css")}
	for _, t := range strings.Split(r.FormValue("tags"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			d.Tags = append(d.Tags, t)
		}
	}
	if r.FormValue("scope") == "all" {
		d.Groups = nil
	}
	if d.Slug == "" {
		d.Slug = slugify(d.Title)
	}
	p.Form, p.Dash, p.OrigSlug = true, d, orig
	if !slugRe.MatchString(d.Slug) {
		return "", errors.New("URL name may only use a-z, 0-9 and dashes")
	}
	if err := d.validate(); err != nil {
		return "", err
	}
	d.Title = cmp(d.Title, d.Slug)
	if p.Back == "/d/"+orig || orig == "" { // new, or renamed from its own page: go to its (new) address
		p.Back = "/d/" + d.Slug
	}
	return "saved", s.m.edit(func() error {
		if d.Slug != orig && slices.ContainsFunc(s.m.dashboards, func(x Dashboard) bool { return x.Slug == d.Slug }) {
			return fmt.Errorf("a dashboard at /d/%s already exists", d.Slug)
		}
		if err := s.m.domainFree(d.Domain, orig); err != nil {
			return err
		}
		if i := slices.IndexFunc(s.m.dashboards, func(x Dashboard) bool { return x.Slug == orig }); orig != "" && i >= 0 {
			s.m.dashboards[i] = d
		} else {
			s.m.dashboards = append(s.m.dashboards, d)
		}
		return nil
	})
}

func (s *server) postNotifier(r *http.Request, p *page) (string, error) {
	id := r.FormValue("id")
	switch r.FormValue("action") {
	case "delete":
		if s.m.isManaged() {
			return "", errManaged
		}
		return "deleted", s.m.edit(func() error {
			s.m.deleteNotifier(id)
			return nil
		})
	case "test":
		s.m.mu.Lock()
		i := slices.IndexFunc(s.m.notifiers, func(n Notifier) bool { return n.ID == id })
		var n Notifier
		if i >= 0 {
			n = s.m.notifiers[i]
		}
		s.m.mu.Unlock()
		if i < 0 {
			return "", errors.New("channel not found")
		}
		if err := s.m.sendTo(n, Event{Test: true}); err != nil {
			return "", fmt.Errorf("test to %s failed: %v", n.Name, err)
		}
		p.Flash = "Test sent to " + n.Name + ". Check that it arrived."
		return "", nil
	}
	if s.m.isManaged() {
		return "", errManaged
	}
	n := Notifier{ID: id, Name: r.FormValue("name"), Type: r.FormValue("type"), URL: r.FormValue("url"), From: r.FormValue("from"),
		Token: r.FormValue("token"), To: r.FormValue("to"), Disabled: r.FormValue("disabled") != "",
		Default: r.FormValue("default") != "", Template: r.FormValue("template")}
	p.Form, p.Notif = true, n
	if err := n.validate(); err != nil {
		return "", err
	}
	err := s.m.edit(func() error {
		if i := slices.IndexFunc(s.m.notifiers, func(x Notifier) bool { return x.ID == n.ID }); n.ID != "" && i >= 0 {
			n.LastSent, n.LastError = s.m.notifiers[i].LastSent, s.m.notifiers[i].LastError
			s.m.notifiers[i] = n
		} else {
			n.ID = newID()
			s.m.notifiers = append(s.m.notifiers, n)
		}
		return nil
	})
	p.Notif = n // keeps the new ID, so fixing a failed test updates instead of duplicating
	if err != nil || r.FormValue("action") != "savetest" {
		return "saved", err
	}
	if err := s.m.sendTo(n, Event{Test: true}); err != nil {
		return "", fmt.Errorf("Saved, but the test to %s failed: %v", n.Name, err)
	}
	return "tested", nil
}

// domainFree fails when another dashboard than the one at slug orig uses domain. mu must be held.
func (m *Monitor) domainFree(domain, orig string) error {
	if domain != "" && slices.ContainsFunc(m.dashboards, func(x Dashboard) bool { return x.Domain == domain && x.Slug != orig }) {
		return fmt.Errorf("another dashboard already uses %s", domain)
	}
	return nil
}

// deleteNotifier removes a channel and unpicks it from monitors. mu must be held.
func (m *Monitor) deleteNotifier(id string) bool {
	n := len(m.notifiers)
	m.notifiers = slices.DeleteFunc(m.notifiers, func(n Notifier) bool { return n.ID == id })
	for _, e := range m.eps { // a monitor whose only picked channel is gone would alert nowhere
		if e.Alert != nil {
			e.Alert.Channels = slices.DeleteFunc(slices.Clone(e.Alert.Channels), func(c string) bool { return c == id })
		}
	}
	return len(m.notifiers) < n
}

// slugify turns a title into a dashboard URL name: "Ops & Infra" -> "ops-infra".
func slugify(title string) string {
	var b strings.Builder
	gap := false
	for _, c := range strings.ToLower(title) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			if gap && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(c)
			gap = false
		} else {
			gap = true
		}
	}
	return b.String()
}

func (s *server) postUser(r *http.Request, me *User) (string, error) {
	name := r.FormValue("name")
	switch r.FormValue("action") {
	case "registration":
		return "saved", s.m.edit(func() error {
			s.m.settings.AllowRegistration = r.FormValue("allow_registration") != ""
			return nil
		})
	case "add":
		_, err := s.addUser(name, r.FormValue("email"), r.FormValue("password"), r.FormValue("password"), r.FormValue("admin") != "")
		return "saved", err
	}
	if name == me.Name {
		return "", errors.New("You can't change or delete your own account here.")
	}
	done := "saved"
	if r.FormValue("action") == "delete" {
		done = "deleted"
	}
	return done, s.m.edit(func() error {
		i := slices.IndexFunc(s.m.users, func(u User) bool { return u.Name == name })
		if i < 0 {
			return errors.New("user not found")
		}
		switch r.FormValue("action") {
		case "delete":
			s.m.users = slices.Delete(s.m.users, i, i+1)
		case "admin":
			s.m.users[i].Admin = !s.m.users[i].Admin
		case "2fa-off": // for a user who lost their phone
			s.m.users[i].TOTP, s.m.users[i].TOTPStep, s.m.users[i].Recovery = "", 0, nil
		}
		return nil
	})
}
