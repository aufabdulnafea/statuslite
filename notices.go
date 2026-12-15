package main

import (
	"encoding/xml"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Notice is an incident or a maintenance window, shown on the dashboards that show one of its groups.
// During an active maintenance window its monitors send no alerts.
type Notice struct {
	ID, Title, Body string
	Maintenance     bool
	Groups          []string  // empty = every group
	Start, End      time.Time // End zero = ongoing (an incident not resolved yet)
}

func (n Notice) Active(t time.Time) bool {
	return !t.Before(n.Start) && (n.End.IsZero() || t.Before(n.End))
}

func (n Notice) covers(group string) bool {
	return len(n.Groups) == 0 || slices.Contains(n.Groups, group)
}

// Kind is "maintenance" or "incident", for display.
func (n Notice) Kind() string {
	return map[bool]string{true: "maintenance", false: "incident"}[n.Maintenance]
}

// State is "active", "scheduled" or "resolved" at t.
func (n Notice) State(t time.Time) string {
	switch {
	case n.Active(t):
		return "active"
	case t.Before(n.Start):
		return "scheduled"
	}
	return "resolved"
}

// inMaintenance reports whether group is in an active maintenance window. mu must be held.
func (m *Monitor) inMaintenance(group string, t time.Time) bool {
	return slices.ContainsFunc(m.notices, func(n Notice) bool { return n.Maintenance && n.Active(t) && n.covers(group) })
}

type noticeView struct {
	Notice
	State, When string
}

// noticesFor lists what a dashboard of these groups (all when empty) should show: active notices,
// maintenance in the next 7 days, and incidents resolved in the last 7 days. Newest first.
func (m *Monitor) noticesFor(groups []string, now time.Time) []noticeView {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []noticeView
	for _, n := range slices.Backward(m.notices) {
		if len(groups) > 0 && len(n.Groups) > 0 && !slices.ContainsFunc(groups, n.covers) {
			continue
		}
		st := n.State(now)
		if st == "scheduled" && n.Start.Sub(now) > 7*24*time.Hour || st == "resolved" && now.Sub(n.End) > 7*24*time.Hour {
			continue
		}
		out = append(out, noticeView{n, st, noticeWhen(n)})
	}
	return out
}

func noticeWhen(n Notice) string {
	const f = "Jan 2 15:04 UTC"
	s := n.Start.UTC().Format(f)
	if !n.End.IsZero() {
		s += " – " + n.End.UTC().Format(f)
	}
	return s
}

// dateInput is the format of <input type="datetime-local">, read as UTC.
const dateInput = "2006-01-02T15:04"

func (s *server) postNotice(r *http.Request, p *page) (string, error) {
	id := r.FormValue("id")
	switch r.FormValue("action") {
	case "delete":
		return "deleted", s.m.edit(func() error {
			s.m.notices = slices.DeleteFunc(s.m.notices, func(n Notice) bool { return n.ID == id })
			return nil
		})
	case "resolve":
		return "saved", s.m.edit(func() error {
			if i := slices.IndexFunc(s.m.notices, func(n Notice) bool { return n.ID == id }); i >= 0 {
				s.m.notices[i].End = time.Now().UTC().Truncate(time.Minute)
			}
			return nil
		})
	}
	n := Notice{ID: id, Title: strings.TrimSpace(r.FormValue("title")), Body: strings.TrimSpace(r.FormValue("body")),
		Maintenance: r.FormValue("kind") == "maintenance", Groups: r.PostForm["groups"]}
	if r.FormValue("scope") == "all" {
		n.Groups = nil
	}
	var errs []error
	at := func(k string) time.Time {
		v := strings.TrimSpace(r.FormValue(k))
		if v == "" {
			return time.Time{}
		}
		t, err := time.Parse(dateInput, v)
		if err != nil {
			errs = append(errs, errors.New("dates must look like 2026-01-31T14:00"))
		}
		return t
	}
	n.Start, n.End = at("start"), at("end")
	p.Form, p.Notice = true, n
	switch {
	case len(errs) > 0:
		return "", errs[0]
	case n.Title == "":
		return "", errors.New("title is required")
	case n.Maintenance && (n.Start.IsZero() || n.End.IsZero()):
		return "", errors.New("maintenance needs a start and an end")
	case !n.End.IsZero() && !n.End.After(n.Start):
		return "", errors.New("the end must be after the start")
	}
	if n.Start.IsZero() {
		n.Start = time.Now().UTC().Truncate(time.Minute)
	}
	return "saved", s.m.edit(func() error {
		if i := slices.IndexFunc(s.m.notices, func(x Notice) bool { return x.ID == n.ID }); n.ID != "" && i >= 0 {
			s.m.notices[i] = n
		} else {
			n.ID = newID()
			s.m.notices = append(s.m.notices, n)
		}
		return nil
	})
}

// feed serves a dashboard's notices as Atom, with the same access rules as the page.
func (s *server) feed(w http.ResponseWriter, r *http.Request) {
	d, ok := s.dashFor(w, r)
	if !ok {
		return
	}
	type link struct {
		Href string `xml:"href,attr"`
	}
	type entry struct {
		Title   string `xml:"title"`
		ID      string `xml:"id"`
		Updated string `xml:"updated"`
		Summary string `xml:"summary"`
	}
	base := scheme(s.https(r)) + "://" + r.Host
	f := struct {
		XMLName xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
		Title   string   `xml:"title"`
		ID      string   `xml:"id"`
		Link    link     `xml:"link"`
		Updated string   `xml:"updated"`
		Entries []entry  `xml:"entry"`
	}{Title: d.Title, ID: base + "/d/" + d.Slug, Link: link{base + "/d/" + d.Slug}, Updated: time.Now().UTC().Format(time.RFC3339)}
	for _, n := range s.m.noticesFor(d.Groups, time.Now()) {
		upd := n.Start
		if n.End.After(upd) && n.State == "resolved" {
			upd = n.End
		}
		f.Entries = append(f.Entries, entry{Title: "[" + n.State + " " + n.Kind() + "] " + n.Title, ID: base + "/notice/" + n.ID,
			Updated: upd.UTC().Format(time.RFC3339), Summary: n.When + "\n\n" + n.Body})
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	w.Write([]byte(xml.Header))
	xml.NewEncoder(w).Encode(f)
}

func scheme(https bool) string { return map[bool]string{true: "https", false: "http"}[https] }
