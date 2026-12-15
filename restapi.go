package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"
)

// The REST API manages one monitor, channel, dashboard or notice at a time, with an API token
// ("read" tokens see no secrets) or an admin session. Bodies are the same JSON as the backup file.

type apiMonitor struct {
	EndpointCfg
	Key, Status, Uptime30 string
	LastCheck             *time.Time `json:",omitempty"`
}

// apiFunc handles an API call after auth: it returns the reply (encoded as JSON), or an error.
type apiFunc func(r *http.Request, who string, write bool) (any, error)

type apiErr struct {
	code int
	msg  string
}

func (e apiErr) Error() string { return e.msg }

var errNotFound = apiErr{http.StatusNotFound, "not found"}

// api wraps an apiFunc: auth with the needed scope, JSON reply, status codes for errors.
func (s *server) api(need string, f apiFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		who, ok := s.apiAuth(w, r, need)
		if !ok {
			return
		}
		write := true
		if t := s.apiToken(r); t != nil {
			write = t.allows("write")
		}
		v, err := f(r, who, write)
		var ae apiErr
		switch {
		case errors.Is(err, errManaged):
			http.Error(w, err.Error(), http.StatusConflict)
			return
		case errors.As(err, &ae):
			http.Error(w, ae.msg, ae.code)
			return
		case err != nil:
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && v != nil {
			w.WriteHeader(http.StatusCreated)
		}
		if v == nil {
			v = map[string]bool{"ok": true}
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(v)
	}
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad JSON: %v", err)
	}
	return nil
}

// redact removes a monitor's secrets, for read-only tokens.
func redact(c EndpointCfg) EndpointCfg {
	c.Token, c.Headers, c.ClientKey, c.Body = "", "", "", ""
	if c.OAuth != nil {
		o := *c.OAuth
		o.ClientSecret = ""
		c.OAuth = &o
	}
	if u, err := url.Parse(c.URL); err == nil && u.User != nil {
		u.User = url.User(u.User.Username())
		c.URL = u.String()
	}
	c.Steps = slices.Clone(c.Steps)
	for i := range c.Steps {
		c.Steps[i].Headers, c.Steps[i].Body = "", ""
	}
	return c
}

// monitorOut is e as the API shows it. mu must be held.
func monitorOut(e *Endpoint, write bool) apiMonitor {
	c := e.EndpointCfg
	if !write {
		c = redact(c)
	}
	v := apiMonitor{EndpointCfg: c, Key: e.Key, Status: "unknown", Uptime30: e.uptime(time.Now(), 30)}
	if n := len(e.Results); n > 0 {
		v.Status = statusOf(e.Results[n-1])
		t := e.Results[n-1].Time
		v.LastCheck = &t
	}
	if e.Paused {
		v.Status = "paused"
	}
	return v
}

func (s *server) apiRoutes(mux *http.ServeMux) {
	m := s.m
	// monitors
	mux.HandleFunc("GET /api/v1/monitors", s.api("read", func(r *http.Request, _ string, write bool) (any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		out := []apiMonitor{}
		for _, e := range m.eps {
			out = append(out, monitorOut(e, write))
		}
		return out, nil
	}))
	mux.HandleFunc("GET /api/v1/monitors/{id}", s.api("read", func(r *http.Request, _ string, write bool) (any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		e := m.findAny(r.PathValue("id"))
		if e == nil {
			return nil, errNotFound
		}
		return monitorOut(e, write), nil
	}))
	putMon := func(r *http.Request, who string, _ bool) (any, error) {
		if m.isManaged() {
			return nil, errManaged
		}
		var c EndpointCfg
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		if c.Kind() == "push" && c.Token == "" {
			c.Token = newToken()
		}
		if r.Method == http.MethodPut {
			m.mu.Lock()
			e := m.findAny(r.PathValue("id"))
			if e != nil {
				c.ID = e.ID
			}
			m.mu.Unlock()
			if e == nil {
				return nil, errNotFound
			}
		} else {
			c.ID = ""
		}
		if err := c.normalize(); err != nil {
			return nil, err
		}
		var out apiMonitor
		err := m.edit(func() error {
			id, err := m.putMonitor(c)
			if err == nil {
				out = monitorOut(m.find(id), true)
			}
			return err
		})
		if err != nil {
			return nil, err
		}
		m.logAudit(who, "api: save monitor "+c.Group+"/"+c.Name)
		return out, nil
	}
	mux.HandleFunc("POST /api/v1/monitors", s.api("write", putMon))
	mux.HandleFunc("PUT /api/v1/monitors/{id}", s.api("write", putMon))
	mux.HandleFunc("DELETE /api/v1/monitors/{id}", s.api("write", func(r *http.Request, who string, _ bool) (any, error) {
		if m.isManaged() {
			return nil, errManaged
		}
		found := false
		m.edit(func() error {
			if e := m.findAny(r.PathValue("id")); e != nil {
				found = m.deleteMonitor(e.ID)
			}
			return nil
		})
		if !found {
			return nil, errNotFound
		}
		m.logAudit(who, "api: delete monitor "+r.PathValue("id"))
		return nil, nil
	}))
	mux.HandleFunc("POST /api/v1/monitors/{id}/{op}", s.api("write", func(r *http.Request, who string, _ bool) (any, error) {
		op := r.PathValue("op")
		if op != "pause" && op != "resume" {
			return nil, errNotFound
		}
		found := false
		m.edit(func() error {
			if e := m.findAny(r.PathValue("id")); e != nil {
				m.setPaused(e, op == "pause")
				found = true
			}
			return nil
		})
		if !found {
			return nil, errNotFound
		}
		m.logAudit(who, "api: "+op+" monitor "+r.PathValue("id"))
		return nil, nil
	}))
	mux.HandleFunc("GET /api/v1/monitors/{id}/results", s.api("read", func(r *http.Request, _ string, write bool) (any, error) {
		m.mu.Lock()
		e := m.findAny(r.PathValue("id"))
		var id string
		var mem []Result
		if e != nil {
			id, mem = e.ID, slices.Clone(e.Results)
		}
		m.mu.Unlock()
		if e == nil {
			return nil, errNotFound
		}
		since := time.Now().Add(-24 * time.Hour)
		if v := r.URL.Query().Get("since"); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return nil, errors.New("since must be an RFC 3339 time like 2026-01-31T14:00:00Z")
			}
			since = t
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		limit = min(max(limit, 1), 10000)
		if r.URL.Query().Get("limit") == "" {
			limit = 1000
		}
		rs := m.hist.raw(id, since, limit)
		if m.hist == nil {
			rs = slices.DeleteFunc(mem, func(x Result) bool { return x.Time.Before(since) })
		}
		if !write {
			for i := range rs {
				rs[i].Error, rs[i].Warn = map[bool]string{true: "failed"}[rs[i].Error != ""], map[bool]string{true: "degraded"}[rs[i].Warn != ""]
			}
		}
		if rs == nil {
			rs = []Result{}
		}
		return rs, nil
	}))
	mux.HandleFunc("GET /api/v1/monitors/{id}/changes", s.api("read", func(r *http.Request, _ string, write bool) (any, error) {
		m.mu.Lock()
		e := m.findAny(r.PathValue("id"))
		m.mu.Unlock()
		if e == nil {
			return nil, errNotFound
		}
		cs := m.hist.changes([]string{e.ID}, time.Now().Add(-keepHourly), time.Now().Add(time.Minute), 1000)
		if !write {
			for i := range cs {
				cs[i].Msg = ""
			}
		}
		if cs == nil {
			cs = []change{}
		}
		return cs, nil
	}))

	// alert channels
	notifOut := func(n Notifier, write bool) Notifier {
		if !write {
			n.Token, n.URL, n.To = "", "", ""
		}
		return n
	}
	mux.HandleFunc("GET /api/v1/notifiers", s.api("read", func(r *http.Request, _ string, write bool) (any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		out := []Notifier{}
		for _, n := range m.notifiers {
			out = append(out, notifOut(n, write))
		}
		return out, nil
	}))
	mux.HandleFunc("GET /api/v1/notifiers/{id}", s.api("read", func(r *http.Request, _ string, write bool) (any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		i := slices.IndexFunc(m.notifiers, func(n Notifier) bool { return n.ID == r.PathValue("id") })
		if i < 0 {
			return nil, errNotFound
		}
		return notifOut(m.notifiers[i], write), nil
	}))
	putNotif := func(r *http.Request, who string, _ bool) (any, error) {
		if m.isManaged() {
			return nil, errManaged
		}
		var n Notifier
		if err := decode(r, &n); err != nil {
			return nil, err
		}
		if err := n.validate(); err != nil {
			return nil, err
		}
		err := m.edit(func() error {
			if r.Method == http.MethodPost {
				n.ID = newID()
				m.notifiers = append(m.notifiers, n)
				return nil
			}
			i := slices.IndexFunc(m.notifiers, func(x Notifier) bool { return x.ID == r.PathValue("id") })
			if i < 0 {
				return errNotFound
			}
			n.ID, n.LastSent, n.LastError = m.notifiers[i].ID, m.notifiers[i].LastSent, m.notifiers[i].LastError
			m.notifiers[i] = n
			return nil
		})
		if err != nil {
			return nil, err
		}
		m.logAudit(who, "api: save channel "+n.Name)
		return n, nil
	}
	mux.HandleFunc("POST /api/v1/notifiers", s.api("write", putNotif))
	mux.HandleFunc("PUT /api/v1/notifiers/{id}", s.api("write", putNotif))
	mux.HandleFunc("DELETE /api/v1/notifiers/{id}", s.api("write", func(r *http.Request, who string, _ bool) (any, error) {
		if m.isManaged() {
			return nil, errManaged
		}
		found := false
		m.edit(func() error { found = m.deleteNotifier(r.PathValue("id")); return nil })
		if !found {
			return nil, errNotFound
		}
		m.logAudit(who, "api: delete channel "+r.PathValue("id"))
		return nil, nil
	}))

	// dashboards
	mux.HandleFunc("GET /api/v1/dashboards", s.api("read", func(r *http.Request, _ string, _ bool) (any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		return append([]Dashboard{}, m.dashboards...), nil
	}))
	mux.HandleFunc("GET /api/v1/dashboards/{slug}", s.api("read", func(r *http.Request, _ string, _ bool) (any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		i := slices.IndexFunc(m.dashboards, func(d Dashboard) bool { return d.Slug == r.PathValue("slug") })
		if i < 0 {
			return nil, errNotFound
		}
		return m.dashboards[i], nil
	}))
	putDash := func(r *http.Request, who string, _ bool) (any, error) {
		if m.isManaged() {
			return nil, errManaged
		}
		var d Dashboard
		if err := decode(r, &d); err != nil {
			return nil, err
		}
		if !slugRe.MatchString(d.Slug) {
			return nil, errors.New("slug may only use a-z, 0-9 and dashes")
		}
		if err := d.validate(); err != nil {
			return nil, err
		}
		d.Title = cmp(d.Title, d.Slug)
		orig := r.PathValue("slug")
		err := m.edit(func() error {
			i := slices.IndexFunc(m.dashboards, func(x Dashboard) bool { return x.Slug == orig })
			if r.Method == http.MethodPut && i < 0 {
				return errNotFound
			}
			if d.Slug != orig && slices.ContainsFunc(m.dashboards, func(x Dashboard) bool { return x.Slug == d.Slug }) {
				return apiErr{http.StatusConflict, "a dashboard at /d/" + d.Slug + " already exists"}
			}
			if err := m.domainFree(d.Domain, orig); err != nil {
				return apiErr{http.StatusConflict, err.Error()}
			}
			if i >= 0 {
				m.dashboards[i] = d
			} else {
				m.dashboards = append(m.dashboards, d)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		m.logAudit(who, "api: save dashboard "+d.Slug)
		return d, nil
	}
	mux.HandleFunc("POST /api/v1/dashboards", s.api("write", putDash))
	mux.HandleFunc("PUT /api/v1/dashboards/{slug}", s.api("write", putDash))
	mux.HandleFunc("DELETE /api/v1/dashboards/{slug}", s.api("write", func(r *http.Request, who string, _ bool) (any, error) {
		if m.isManaged() {
			return nil, errManaged
		}
		found := false
		m.edit(func() error {
			n := len(m.dashboards)
			m.dashboards = slices.DeleteFunc(m.dashboards, func(d Dashboard) bool { return d.Slug == r.PathValue("slug") })
			found = len(m.dashboards) < n
			return nil
		})
		if !found {
			return nil, errNotFound
		}
		m.logAudit(who, "api: delete dashboard "+r.PathValue("slug"))
		return nil, nil
	}))

	// incidents, maintenance and announcements
	mux.HandleFunc("GET /api/v1/notices", s.api("read", func(r *http.Request, _ string, _ bool) (any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		return append([]Notice{}, m.notices...), nil
	}))
	mux.HandleFunc("GET /api/v1/notices/{id}", s.api("read", func(r *http.Request, _ string, _ bool) (any, error) {
		m.mu.Lock()
		defer m.mu.Unlock()
		i := slices.IndexFunc(m.notices, func(n Notice) bool { return n.ID == r.PathValue("id") })
		if i < 0 {
			return nil, errNotFound
		}
		return m.notices[i], nil
	}))
	putNotice := func(r *http.Request, who string, _ bool) (any, error) {
		var n Notice
		if err := decode(r, &n); err != nil {
			return nil, err
		}
		if err := n.validate(time.Now().UTC().Truncate(time.Minute)); err != nil {
			return nil, err
		}
		err := m.edit(func() error {
			if r.Method == http.MethodPost {
				n.ID = newID()
				m.notices = append(m.notices, n)
				return nil
			}
			i := slices.IndexFunc(m.notices, func(x Notice) bool { return x.ID == r.PathValue("id") })
			if i < 0 {
				return errNotFound
			}
			n.ID = m.notices[i].ID
			m.notices[i] = n
			return nil
		})
		if err != nil {
			return nil, err
		}
		if r.Method == http.MethodPost {
			m.tellSubscribers(n, "new")
		}
		m.logAudit(who, "api: save notice "+n.Title)
		return n, nil
	}
	mux.HandleFunc("POST /api/v1/notices", s.api("write", putNotice))
	mux.HandleFunc("PUT /api/v1/notices/{id}", s.api("write", putNotice))
	mux.HandleFunc("DELETE /api/v1/notices/{id}", s.api("write", func(r *http.Request, who string, _ bool) (any, error) {
		found := false
		m.edit(func() error {
			n := len(m.notices)
			m.notices = slices.DeleteFunc(m.notices, func(x Notice) bool { return x.ID == r.PathValue("id") })
			found = len(m.notices) < n
			return nil
		})
		if !found {
			return nil, errNotFound
		}
		m.logAudit(who, "api: delete notice "+r.PathValue("id"))
		return nil, nil
	}))
	mux.HandleFunc("POST /api/v1/notices/{id}/updates", s.api("write", func(r *http.Request, who string, _ bool) (any, error) {
		var u NoticeUpdate
		if err := decode(r, &u); err != nil {
			return nil, err
		}
		if !slices.Contains(updateStatuses, u.Status) || u.Text == "" {
			return nil, errors.New("an update needs a Status (investigating, identified, monitoring or resolved) and Text")
		}
		u.Time = time.Now().UTC()
		var n Notice
		err := m.edit(func() error {
			i := slices.IndexFunc(m.notices, func(x Notice) bool { return x.ID == r.PathValue("id") })
			if i < 0 {
				return errNotFound
			}
			x := &m.notices[i]
			x.Updates = append(x.Updates, u)
			if u.Status == "resolved" && x.End.IsZero() {
				x.End = u.Time
			}
			n = *x
			return nil
		})
		if err != nil {
			return nil, err
		}
		m.tellSubscribers(n, "updated")
		m.logAudit(who, "api: update notice "+n.Title)
		return n, nil
	}))
}

// findAny finds a monitor by ID or by its group_name key. mu must be held.
func (m *Monitor) findAny(id string) *Endpoint {
	if e := m.find(id); e != nil {
		return e
	}
	return m.byKey[id]
}
