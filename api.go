package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// APIToken lets scripts read and replace the configuration and scrape /metrics. Only its hash is kept.
type APIToken struct {
	ID, Name, Hash string
	Created, Used  time.Time
}

// Audit is one admin change, for Manage → API & backup.
type Audit struct {
	Time         time.Time
	User, Action string
}

const keepAudit = 200

func hashToken(t string) string { s := sha256.Sum256([]byte(t)); return hex.EncodeToString(s[:]) }

// logAudit records who changed what, and saves.
func (m *Monitor) logAudit(user, action string) {
	m.edit(func() error {
		m.audit = append(m.audit, Audit{time.Now(), user, action})
		m.audit = m.audit[max(0, len(m.audit)-keepAudit):]
		return nil
	})
}

// apiToken checks the Bearer token and returns its name, or "".
func (s *server) apiToken(r *http.Request) string {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return ""
	}
	h := hashToken(tok)
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	for i := range s.m.tokens {
		if t := &s.m.tokens[i]; subtle.ConstantTimeCompare([]byte(h), []byte(t.Hash)) == 1 {
			t.Used = time.Now()
			return t.Name
		}
	}
	return ""
}

// apiAuth allows an API token or an admin's session; it answers 401 itself otherwise.
func (s *server) apiAuth(w http.ResponseWriter, r *http.Request) (who string, ok bool) {
	if name := s.apiToken(r); name != "" {
		return "token " + name, true
	}
	if u := s.user(r); u != nil && u.Admin {
		return u.Name, true
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return "", false
}

// export is the configuration without users, settings or history: the backup / import format.
type export struct {
	Monitors   []EndpointCfg `json:"monitors"`
	Dashboards []Dashboard   `json:"dashboards"`
	Notifiers  []Notifier    `json:"notifiers"`
	Notices    []Notice      `json:"notices"`
}

func (m *Monitor) export() export {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := export{Dashboards: slices.Clone(m.dashboards), Notifiers: slices.Clone(m.notifiers), Notices: slices.Clone(m.notices)}
	for _, e := range m.eps {
		x.Monitors = append(x.Monitors, e.EndpointCfg)
	}
	return x
}

// importConfig validates x and replaces the configuration with it. Monitors keep their history when their ID matches.
func (m *Monitor) importConfig(x export) error {
	keys, slugs := map[string]bool{}, map[string]bool{}
	for i := range x.Monitors {
		c := &x.Monitors[i]
		if err := c.normalize(); err != nil {
			return fmt.Errorf("monitor %q: %w", c.Name, err)
		}
		if k := key(c.Group, c.Name); keys[k] {
			return fmt.Errorf("duplicate monitor %q", k)
		} else {
			keys[k] = true
		}
		if c.ID == "" {
			c.ID = newID()
		}
	}
	for _, d := range x.Dashboards {
		if !slugRe.MatchString(d.Slug) || slugs[d.Slug] {
			return fmt.Errorf("dashboard slug %q must be unique and match [a-z0-9-]+", d.Slug)
		}
		slugs[d.Slug] = true
		if err := d.validate(); err != nil {
			return fmt.Errorf("dashboard %q: %w", d.Slug, err)
		}
	}
	for i := range x.Notifiers {
		if err := x.Notifiers[i].validate(); err != nil {
			return fmt.Errorf("channel %q: %w", x.Notifiers[i].Name, err)
		}
		if x.Notifiers[i].ID == "" {
			x.Notifiers[i].ID = newID()
		}
	}
	for i := range x.Notices {
		if strings.TrimSpace(x.Notices[i].Title) == "" {
			return errors.New("every notice needs a title")
		}
		if x.Notices[i].ID == "" {
			x.Notices[i].ID = newID()
		}
	}
	return m.edit(func() error {
		var eps []*Endpoint
		for _, c := range x.Monitors {
			e := &Endpoint{EndpointCfg: c, added: time.Now()}
			if old := m.find(c.ID); old != nil && old.Kind() == c.Kind() {
				e.state, e.added = old.state, old.added
			}
			eps = append(eps, e)
		}
		m.eps, m.dashboards, m.notifiers, m.notices = eps, x.Dashboards, x.Notifiers, x.Notices
		m.reindex()
		return nil
	})
}

// config serves GET (export) and PUT (import) /api/v1/config.
func (s *server) config(w http.ResponseWriter, r *http.Request) {
	who, ok := s.apiAuth(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="upbeat-config.json"`)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(s.m.export())
		return
	}
	if err := s.importFrom(r.Body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.m.logAudit(who, "imported the configuration")
	w.Write([]byte("ok"))
}

func (s *server) importFrom(rd io.Reader) error {
	var x export
	dec := json.NewDecoder(rd)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&x); err != nil {
		return fmt.Errorf("not an Upbeat configuration: %v", err)
	}
	return s.m.importConfig(x)
}

// metrics serves Prometheus text format; it needs an API token.
func (s *server) metrics(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.apiAuth(w, r); !ok {
		return
	}
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	var b strings.Builder
	b.WriteString("# HELP upbeat_up 1 when the latest check passed.\n# TYPE upbeat_up gauge\n")
	b.WriteString("# HELP upbeat_response_seconds Duration of the latest check.\n# TYPE upbeat_response_seconds gauge\n")
	b.WriteString("# HELP upbeat_paused 1 when checks are paused.\n# TYPE upbeat_paused gauge\n")
	s.m.mu.Lock()
	for _, e := range s.m.eps {
		l := fmt.Sprintf(`{group="%s",name="%s",kind="%s"}`, esc.Replace(e.Group), esc.Replace(e.Name), e.Kind())
		fmt.Fprintf(&b, "upbeat_paused%s %d\n", l, map[bool]int{true: 1}[e.Paused])
		if n := len(e.Results); n > 0 {
			last := e.Results[n-1]
			fmt.Fprintf(&b, "upbeat_up%s %d\nupbeat_response_seconds%s %g\n", l, map[bool]int{true: 1}[last.Success], l, last.Duration.Seconds())
		}
	}
	s.m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	w.Write([]byte(b.String()))
}

// publicGroups are the groups some public dashboard shows; nil means every group.
func (m *Monitor) publicGroups() (groups []string, any bool) {
	for _, d := range m.dashboards {
		if d.Public {
			if len(d.Groups) == 0 {
				return nil, true
			}
			any = true
			groups = append(groups, d.Groups...)
		}
	}
	return groups, any
}

// badge serves an SVG status badge for a monitor that a public dashboard shows.
func (s *server) badge(w http.ResponseWriter, r *http.Request) {
	k := strings.TrimSuffix(r.PathValue("key"), ".svg")
	s.m.mu.Lock()
	e := s.m.byKey[k]
	groups, any := s.m.publicGroups()
	var label, status string
	if e != nil {
		label, status = e.Name, "unknown"
		if n := len(e.Results); n > 0 {
			status = map[bool]string{true: "up", false: "down"}[e.Results[n-1].Success]
			if u := e.uptime(time.Now(), 30); u != "" {
				status += " · " + u
			}
		}
		if e.Paused {
			status = "paused"
		}
	}
	s.m.mu.Unlock()
	if e == nil || !any || groups != nil && !slices.Contains(groups, e.Group) { // private monitors stay private
		http.NotFound(w, r)
		return
	}
	color := map[string]string{"up": "#16a34a", "down": "#dc2626"}[strings.Fields(status)[0]]
	if color == "" {
		color = "#6b7280"
	}
	lw, sw := 10+7*len([]rune(label)), 10+7*len([]rune(status)) // shortcut: width from a fixed 7px per character; fine for short names
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "max-age=60")
	fmt.Fprintf(w, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">`+
		`<rect width="%d" height="20" fill="#555"/><rect x="%d" width="%d" height="20" fill="%s"/>`+
		`<g fill="#fff" font-family="Verdana,sans-serif" font-size="11"><text x="5" y="14">%s</text><text x="%d" y="14">%s</text></g></svg>`,
		lw+sw, html.EscapeString(label), html.EscapeString(status), lw, lw, sw, color, html.EscapeString(label), lw+5, html.EscapeString(status))
}

// status serves a dashboard as JSON, with the same access rules as the page and without error details.
func (s *server) status(w http.ResponseWriter, r *http.Request) {
	d, ok := s.dashFor(w, r)
	if !ok {
		return
	}
	groups, sum := s.m.view(d.Groups, false)
	type mon struct {
		Name, Key, Kind, Status, Uptime, Avg string
	}
	type grp struct {
		Name     string
		Monitors []mon
	}
	out := struct {
		Title, Status string
		Up, Down      int
		Groups        []grp
		Notices       []noticeView
	}{Title: d.Title, Status: sum.State(), Up: sum.Up, Down: sum.Down, Notices: s.m.noticesFor(d.Groups, time.Now())}
	for _, g := range groups {
		gr := grp{Name: g.Name}
		for _, e := range g.Endpoints {
			gr.Monitors = append(gr.Monitors, mon{e.Name, e.Key, e.Kind, e.Status, e.Uptime, e.Avg})
		}
		out.Groups = append(out.Groups, gr)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// postAPI manages tokens and imports an uploaded backup.
func (s *server) postAPI(r *http.Request, p *page) (string, error) {
	switch r.FormValue("action") {
	case "token":
		name := strings.TrimSpace(r.FormValue("name"))
		if name == "" {
			return "", errors.New("give the token a name, like the script that uses it")
		}
		tok := "upb_" + newToken()
		p.NewToken = tok
		return "", s.m.edit(func() error {
			s.m.tokens = append(s.m.tokens, APIToken{ID: newID(), Name: name, Hash: hashToken(tok), Created: time.Now()})
			return nil
		})
	case "revoke":
		id := r.FormValue("id")
		return "deleted", s.m.edit(func() error {
			s.m.tokens = slices.DeleteFunc(s.m.tokens, func(t APIToken) bool { return t.ID == id })
			return nil
		})
	case "import":
		f, _, err := r.FormFile("file")
		if err != nil {
			return "", errors.New("choose a backup file to import")
		}
		defer f.Close()
		return "imported", s.importFrom(f)
	}
	return "", errors.New("unknown action")
}
