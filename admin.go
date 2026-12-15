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
		default:
			http.NotFound(w, r)
			return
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
	} else if !s.loadForm(r, &p) {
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

func cmp(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// loadForm fills the edit form for GET ?new or ?id=; false when the id is unknown.
func (s *server) loadForm(r *http.Request, p *page) bool {
	q := r.URL.Query()
	id, isNew := q.Get("id"), q.Has("new")
	if id == "" && !isNew {
		return true
	}
	p.Form = true
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	switch p.Section {
	case "monitors":
		p.Kind = cmp(q.Get("kind"), "http")
		p.Mon = EndpointCfg{Group: q.Get("group"), Interval: time.Minute, Timeout: 10 * time.Second, Status: 200, Heartbeat: 25 * time.Hour, Alert: &AlertCfg{3, 2}}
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
	}
	return true
}

// fillAdmin adds the list data every admin page shows.
func (s *server) fillAdmin(r *http.Request, p *page) {
	if p.Section == "monitors" {
		p.Monitors, _ = s.m.view(nil, true)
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
	for _, g := range p.Dash.Groups { // keep groups that have no monitors yet
		if !slices.Contains(p.AllGroups, g) {
			p.AllGroups = append(p.AllGroups, g)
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
	p.Settings = st
	addr, err := siteURL(st.URL)
	if err == nil {
		err = c.validate()
	}
	if err != nil {
		return "", err
	}
	if err := s.m.edit(func() error {
		s.m.settings.Title, s.m.settings.URL, s.m.settings.SMTP = st.Title, addr, c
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
		return "deleted", s.m.edit(func() error {
			s.m.eps = slices.DeleteFunc(s.m.eps, func(e *Endpoint) bool { return e.ID == id })
			s.m.reindex()
			return nil
		})
	case "pause":
		return "saved", s.m.edit(func() error {
			if e := s.m.find(id); e != nil {
				e.Paused = !e.Paused
				e.next = time.Time{}
				e.added = time.Now() // a resumed push monitor gets a fresh heartbeat window
			}
			return nil
		})
	}
	c, err := parseMonitor(r)
	p.Form, p.Mon, p.Kind = true, c, r.FormValue("kind")
	if err != nil {
		return "", err
	}
	return "saved", s.m.edit(func() error {
		k := key(c.Group, c.Name)
		if e := s.m.byKey[k]; e != nil && e.ID != c.ID {
			return fmt.Errorf("a monitor named %q already exists in group %q", c.Name, c.Group)
		}
		if e := s.m.find(c.ID); e != nil {
			if e.Kind() != c.Kind() {
				e.state = state{}
			}
			e.EndpointCfg, e.next = c, time.Time{}
		} else {
			c.ID = newID()
			s.m.eps = append(s.m.eps, &Endpoint{EndpointCfg: c, added: time.Now()})
			if c.Kind() == "push" { // show the new token and curl command next
				p.Next = "/admin/monitors?id=" + c.ID
				if p.Back != "" {
					p.Next += "&back=" + url.QueryEscape(p.Back)
				}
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

func parseMonitor(r *http.Request) (EndpointCfg, error) {
	f := r.PostForm
	c := EndpointCfg{ID: f.Get("id"), Name: f.Get("name"), Group: f.Get("group"), BodyContains: f.Get("body_contains"),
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
	switch f.Get("kind") {
	case "http":
		c.URL, c.Status = strings.TrimSpace(f.Get("url")), num("status")
	case "tcp":
		c.URL = "tcp://" + strings.TrimPrefix(strings.TrimSpace(f.Get("host")), "tcp://")
	case "push":
		c.Heartbeat = dur("heartbeat", "Heartbeat")
		if c.Token == "" {
			c.Token = newToken()
		}
	default:
		return c, errors.New("pick a monitor type")
	}
	if c.Kind() != "push" {
		c.Interval, c.Timeout, c.MaxResponseTime = dur("interval", "Interval"), dur("timeout", "Timeout"), dur("max_response_time", "Max response time")
	}
	if f.Get("alert") != "" {
		c.Alert = &AlertCfg{num("failure_threshold"), num("success_threshold")}
	}
	if strings.TrimSpace(c.Name) == "" && c.Kind() != "push" {
		if u, err := url.Parse(c.URL); err == nil {
			c.Name = u.Hostname()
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
	orig := r.FormValue("orig")
	if r.FormValue("action") == "delete" {
		return "deleted", s.m.edit(func() error {
			s.m.dashboards = slices.DeleteFunc(s.m.dashboards, func(d Dashboard) bool { return d.Slug == orig })
			return nil
		})
	}
	d := Dashboard{Slug: strings.ToLower(strings.TrimSpace(r.FormValue("slug"))), Title: strings.TrimSpace(r.FormValue("title")),
		Description: strings.TrimSpace(r.FormValue("description")), Public: r.FormValue("public") != "", Groups: r.PostForm["groups"]}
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
	d.Title = cmp(d.Title, d.Slug)
	if p.Back == "/d/"+orig || orig == "" { // new, or renamed from its own page: go to its (new) address
		p.Back = "/d/" + d.Slug
	}
	return "saved", s.m.edit(func() error {
		if d.Slug != orig && slices.ContainsFunc(s.m.dashboards, func(x Dashboard) bool { return x.Slug == d.Slug }) {
			return fmt.Errorf("a dashboard at /d/%s already exists", d.Slug)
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
		return "deleted", s.m.edit(func() error {
			s.m.notifiers = slices.DeleteFunc(s.m.notifiers, func(n Notifier) bool { return n.ID == id })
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
	n := Notifier{ID: id, Name: r.FormValue("name"), Type: r.FormValue("type"), URL: r.FormValue("url"),
		Token: r.FormValue("token"), To: r.FormValue("to"), Disabled: r.FormValue("disabled") != ""}
	p.Form, p.Notif = true, n
	if err := n.validate(); err != nil {
		return "", err
	}
	err := s.m.edit(func() error {
		if i := slices.IndexFunc(s.m.notifiers, func(x Notifier) bool { return x.ID == n.ID }); n.ID != "" && i >= 0 {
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
			s.m.users[i].TOTP, s.m.users[i].TOTPStep = "", 0
		}
		return nil
	})
}
