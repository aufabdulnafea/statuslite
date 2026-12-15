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
	"strconv"
	"strings"
	"time"
)

// APIToken lets scripts read and replace the configuration and scrape /metrics. Only its hash is kept.
type APIToken struct {
	ID, Name, Hash string
	Created, Used  time.Time
	Scope          string `json:",omitempty"` // "read", "write", "probe"; empty (older tokens) = write
	Region         string `json:",omitempty"` // probe tokens: the region it reports for
}

// allows reports whether the token may do something that needs scope "read" or "write".
func (t APIToken) allows(need string) bool {
	switch t.Scope {
	case "", "write":
		return true
	case "read":
		return need == "read"
	}
	return false
}

// Audit is one admin change, for Manage → API & backup.
type Audit struct {
	Time         time.Time
	User, Action string
}

const keepAudit = 1000

func hashToken(t string) string { s := sha256.Sum256([]byte(t)); return hex.EncodeToString(s[:]) }

// logAudit records who changed what, and saves.
func (m *Monitor) logAudit(user, action string) {
	m.edit(func() error {
		m.audit = append(m.audit, Audit{time.Now(), user, action})
		m.audit = m.audit[max(0, len(m.audit)-keepAudit):]
		return nil
	})
}

// apiToken checks the Bearer token and returns a copy of it, or nil.
func (s *server) apiToken(r *http.Request) *APIToken {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return nil
	}
	h := hashToken(tok)
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	for i := range s.m.tokens {
		if t := &s.m.tokens[i]; subtle.ConstantTimeCompare([]byte(h), []byte(t.Hash)) == 1 {
			t.Used = time.Now()
			c := *t
			return &c
		}
	}
	return nil
}

// apiAuth allows an API token with the needed scope ("read" or "write") or an admin's session; it answers 401/403 itself otherwise.
func (s *server) apiAuth(w http.ResponseWriter, r *http.Request, need string) (who string, ok bool) {
	if t := s.apiToken(r); t != nil {
		if !t.allows(need) {
			http.Error(w, "this token may not "+need, http.StatusForbidden)
			return "", false
		}
		return "token " + t.Name, true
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

// importConfig validates x and replaces the configuration with it. Monitors keep their history when their ID
// matches, or, without an ID, when their group and name do. managed keeps pause states (config files have none).
func (m *Monitor) importConfig(x export, managed bool) error {
	keys, slugs, nids := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range x.Notifiers {
		n := &x.Notifiers[i]
		if err := n.validate(); err != nil {
			return fmt.Errorf("channel %q: %w", n.Name, err)
		}
		if n.ID == "" && managed {
			n.ID = n.Name // config files refer to channels by name
		} else if n.ID == "" {
			n.ID = newID()
		}
		if nids[n.ID] {
			return fmt.Errorf("two channels named %q", n.ID)
		}
		nids[n.ID] = true
	}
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
		if c.Alert != nil {
			for _, ch := range c.Alert.Channels {
				if !nids[ch] {
					return fmt.Errorf("monitor %q: no alert channel %q", c.Name, ch)
				}
			}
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
	for i := range x.Notices {
		if err := x.Notices[i].validate(time.Now()); err != nil {
			return fmt.Errorf("notice %q: %w", x.Notices[i].Title, err)
		}
		if x.Notices[i].ID == "" {
			x.Notices[i].ID = newID()
		}
	}
	return m.edit(func() error {
		var eps []*Endpoint
		kept := map[string]bool{}
		for _, c := range x.Monitors {
			old := m.find(c.ID)
			if c.ID == "" || old == nil {
				old = m.byKey[key(c.Group, c.Name)]
				if c.ID == "" && old != nil {
					c.ID = old.ID
				}
			}
			if c.ID == "" || old != nil && old.ID != c.ID {
				c.ID = newID()
			}
			e := &Endpoint{EndpointCfg: c, added: time.Now()}
			if old != nil && old.ID == c.ID {
				if old.Kind() == c.Kind() {
					e.state, e.added, e.regional = old.state, old.added, old.regional
				}
				if managed {
					e.Paused = old.Paused
				}
				kept[c.ID] = true
			}
			eps = append(eps, e)
		}
		for _, e := range m.eps {
			if !kept[e.ID] {
				m.settle(e, "was removed while down")
				m.hist.forget(e.ID)
			}
		}
		m.eps, m.dashboards, m.notifiers = eps, x.Dashboards, mergeStatus(x.Notifiers, m.notifiers)
		if x.Notices != nil || !managed {
			m.notices = x.Notices
		}
		m.reindex()
		return nil
	})
}

// mergeStatus keeps the last delivery status of channels that stay.
func mergeStatus(ns, old []Notifier) []Notifier {
	for i := range ns {
		if j := slices.IndexFunc(old, func(o Notifier) bool { return o.ID == ns[i].ID }); j >= 0 {
			ns[i].LastSent, ns[i].LastError = old[j].LastSent, old[j].LastError
		}
	}
	return ns
}

// applyConfig makes a managed config file's monitors, dashboards and channels the configuration. Notices stay.
func (m *Monitor) applyConfig(cfg *Config) error {
	x := export{Dashboards: cfg.Dashboards, Notifiers: slices.Clone(cfg.Notifiers)}
	x.Monitors = append(append(x.Monitors, cfg.Endpoints...), cfg.ExternalEndpoints...)
	if x.Dashboards == nil {
		x.Dashboards = []Dashboard{}
	}
	m.mu.Lock()
	m.managed = true
	m.mu.Unlock()
	return m.importConfig(x, true)
}

// errManaged refuses changes the config file owns.
var errManaged = errors.New("monitors, dashboards and alert channels are managed in the config file: change them there and reload (SIGHUP)")

func (m *Monitor) isManaged() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.managed
}

// config serves GET (export) and PUT (import) /api/v1/config.
func (s *server) config(w http.ResponseWriter, r *http.Request) {
	who, ok := s.apiAuth(w, r, "write") // the export holds channel secrets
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
	if err := s.importFrom(r.Body); errors.Is(err, errManaged) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	} else if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.m.logAudit(who, "imported the configuration")
	w.Write([]byte("ok"))
}

func (s *server) importFrom(rd io.Reader) error {
	if s.m.isManaged() {
		return errManaged
	}
	var x export
	dec := json.NewDecoder(rd)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&x); err != nil {
		return fmt.Errorf("not an Upbeat configuration: %v", err)
	}
	return s.m.importConfig(x, false)
}

// metrics serves Prometheus text format; it needs an API token.
func (s *server) metrics(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.apiAuth(w, r, "read"); !ok {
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

// badge serves an SVG badge for a monitor that a public dashboard shows.
// ?type= status (default), uptime (&days=1|7|30|90), response or cert; ?label= replaces the monitor name.
func (s *server) badge(w http.ResponseWriter, r *http.Request) {
	k := strings.TrimSuffix(r.PathValue("key"), ".svg")
	q := r.URL.Query()
	now := time.Now()
	s.m.mu.Lock()
	e := s.m.byKey[k]
	groups, any := s.m.publicGroups()
	var label, value, color string
	if e != nil {
		value, color = "unknown", "#6b7280"
		n := len(e.Results)
		switch q.Get("type") {
		case "uptime":
			days := 30
			if d, err := strconv.Atoi(q.Get("days")); err == nil && slices.Contains([]int{1, 7, 30, 90}, d) {
				days = d
			}
			label = cmp(q.Get("label"), e.Name+" uptime "+strconv.Itoa(days)+"d")
			if u := e.uptime(now, days); u != "" {
				value = u
				pct, _ := strconv.ParseFloat(strings.TrimSuffix(u, "%"), 64)
				color = map[bool]string{true: "#16a34a", false: map[bool]string{true: "#d97706", false: "#dc2626"}[pct >= 95]}[pct >= 99]
			}
		case "response":
			label = cmp(q.Get("label"), e.Name+" response")
			if n > 0 {
				var total time.Duration
				for _, r := range e.Results {
					total += r.Duration
				}
				avg := total / time.Duration(n)
				value, color = avg.Round(time.Millisecond).String(), map[bool]string{true: "#16a34a", false: "#d97706"}[avg < time.Second]
			}
		case "cert":
			label = cmp(q.Get("label"), e.Name+" certificate")
			if !e.Cert.IsZero() {
				days := int(time.Until(e.Cert).Hours() / 24)
				value = strconv.Itoa(days) + " days"
				color = map[bool]string{true: "#16a34a", false: map[bool]string{true: "#d97706", false: "#dc2626"}[days >= 7]}[days >= 30]
			}
		default:
			label = cmp(q.Get("label"), e.Name)
			if n > 0 {
				st := statusOf(e.Results[n-1])
				value, color = st, map[string]string{"up": "#16a34a", "down": "#dc2626", "degraded": "#d97706"}[st]
				if u := e.uptime(now, 30); u != "" {
					value += " · " + u
				}
			}
		}
		if e.Paused {
			value, color = "paused", "#6b7280"
		}
	}
	s.m.mu.Unlock()
	if e == nil || !any || groups != nil && !slices.Contains(groups, e.Group) { // private monitors stay private
		http.NotFound(w, r)
		return
	}
	lw, sw := 10+7*len([]rune(label)), 10+7*len([]rune(value)) // shortcut: width from a fixed 7px per character; fine for short names
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "max-age=60")
	fmt.Fprintf(w, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s">`+
		`<rect width="%d" height="20" fill="#555"/><rect x="%d" width="%d" height="20" fill="%s"/>`+
		`<g fill="#fff" font-family="Verdana,sans-serif" font-size="11"><text x="5" y="14">%s</text><text x="%d" y="14">%s</text></g></svg>`,
		lw+sw, html.EscapeString(label), html.EscapeString(value), lw, lw, sw, color, html.EscapeString(label), lw+5, html.EscapeString(value))
}

// status serves a dashboard as JSON, with the same access rules as the page and without error details.
func (s *server) status(w http.ResponseWriter, r *http.Request) {
	d, ok := s.dashFor(w, r)
	if !ok {
		return
	}
	groups, sum := s.m.view(d, false)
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
		scope, region := cmp(r.FormValue("scope"), "write"), strings.TrimSpace(r.FormValue("region"))
		if !slices.Contains([]string{"read", "write", "probe"}, scope) {
			return "", errors.New("pick what the token may do")
		}
		if scope != "probe" {
			region = ""
		} else if !regionRe.MatchString(region) || region == "local" {
			return "", errors.New("a probe token needs a region name like eu-west (a-z, 0-9 and dashes; not \"local\")")
		}
		tok := "upb_" + newToken()
		p.NewToken = tok
		return "", s.m.edit(func() error {
			s.m.tokens = append(s.m.tokens, APIToken{ID: newID(), Name: name, Hash: hashToken(tok), Created: time.Now(), Scope: scope, Region: region})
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
