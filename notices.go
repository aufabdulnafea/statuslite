package main

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // recurring maintenance needs time zones; the distroless image may not ship them
)

// Notice is an incident, a maintenance window or an announcement, shown on the dashboards that show one of its groups.
// During an active maintenance window its monitors send no alerts.
type Notice struct {
	ID, Title, Body string
	Maintenance     bool
	Announce        bool           `json:",omitempty"` // a banner, e.g. "new status page"; never mutes alerts
	Level           string         `json:",omitempty"` // announcements: "info" (default) or "warning"
	Groups          []string       // empty = every group
	Start, End      time.Time      // End zero = ongoing (an incident not resolved yet). Recurring: first window, and repeat until End
	Repeat          string         `json:",omitempty"` // maintenance: "" once, "daily" or "weekly"
	Days            []time.Weekday `json:",omitempty"` // weekly: on these days
	Length          time.Duration  `json:",omitempty"` // recurring: how long each window lasts
	TZ              string         `json:",omitempty"` // recurring: the window's clock time is in this zone; empty = UTC
	Updates         []NoticeUpdate `json:",omitempty"` // incident timeline, oldest first
}

// NoticeUpdate is one entry of an incident's timeline.
type NoticeUpdate struct {
	Time   time.Time
	Status string // investigating, identified, monitoring or resolved
	Text   string
}

var updateStatuses = []string{"investigating", "identified", "monitoring", "resolved"}

func (n Notice) loc() *time.Location {
	if l, err := time.LoadLocation(n.TZ); err == nil {
		return l
	}
	return time.UTC
}

// window returns the start of the recurring window that contains t, or zero.
func (n Notice) window(t time.Time) time.Time {
	loc := n.loc()
	lt, first := t.In(loc), n.Start.In(loc)
	h, mi, sec := first.Clock()
	for back := 0; back <= int(n.Length/(24*time.Hour))+1; back++ {
		d := lt.AddDate(0, 0, -back)
		st := time.Date(d.Year(), d.Month(), d.Day(), h, mi, sec, 0, loc)
		if st.Before(n.Start) || n.Repeat == "weekly" && !slices.Contains(n.Days, st.Weekday()) || !n.End.IsZero() && !st.Before(n.End) {
			continue
		}
		if !t.Before(st) && t.Before(st.Add(n.Length)) {
			return st
		}
	}
	return time.Time{}
}

// next returns the start of the next recurring window after t within 8 days, or zero.
func (n Notice) next(t time.Time) time.Time {
	loc := n.loc()
	lt, first := t.In(loc), n.Start.In(loc)
	h, mi, sec := first.Clock()
	for fwd := 0; fwd <= 8; fwd++ {
		d := lt.AddDate(0, 0, fwd)
		st := time.Date(d.Year(), d.Month(), d.Day(), h, mi, sec, 0, loc)
		if st.After(t) && !st.Before(n.Start) && (n.Repeat != "weekly" || slices.Contains(n.Days, st.Weekday())) && (n.End.IsZero() || st.Before(n.End)) {
			return st
		}
	}
	return time.Time{}
}

func (n Notice) Active(t time.Time) bool {
	if n.Repeat != "" {
		return !n.window(t).IsZero()
	}
	return !t.Before(n.Start) && (n.End.IsZero() || t.Before(n.End))
}

func (n Notice) covers(group string) bool {
	return len(n.Groups) == 0 || slices.Contains(n.Groups, group)
}

// Kind is "maintenance", "announcement" or "incident", for display.
func (n Notice) Kind() string {
	switch {
	case n.Maintenance:
		return "maintenance"
	case n.Announce:
		return "announcement"
	}
	return "incident"
}

// State is "active", "scheduled" or "resolved" at t.
func (n Notice) State(t time.Time) string {
	switch {
	case n.Active(t):
		return "active"
	case n.Repeat != "" && (n.End.IsZero() || t.Before(n.End)), t.Before(n.Start):
		return "scheduled"
	}
	return "resolved"
}

// Progress is the incident's latest timeline status, or "".
func (n Notice) Progress() string {
	if len(n.Updates) == 0 {
		return ""
	}
	return n.Updates[len(n.Updates)-1].Status
}

// inMaintenance reports whether group is in an active maintenance window. mu must be held.
func (m *Monitor) inMaintenance(group string, t time.Time) bool {
	return slices.ContainsFunc(m.notices, func(n Notice) bool { return n.Maintenance && n.Active(t) && n.covers(group) })
}

type noticeView struct {
	Notice
	State, When string
	Timeline    []NoticeUpdate // newest first
}

func newNoticeView(n Notice, now time.Time) noticeView {
	v := noticeView{Notice: n, State: n.State(now), When: noticeWhen(n, now), Timeline: slices.Clone(n.Updates)}
	slices.Reverse(v.Timeline)
	return v
}

// noticesFor lists what a dashboard of these groups (all when empty) should show: active notices,
// maintenance in the next 7 days, and incidents resolved in the last 7 days. Announcements come first, then newest first.
func (m *Monitor) noticesFor(groups []string, now time.Time) []noticeView {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []noticeView
	for _, n := range slices.Backward(m.notices) {
		if len(groups) > 0 && len(n.Groups) > 0 && !slices.ContainsFunc(groups, n.covers) {
			continue
		}
		st := n.State(now)
		start := n.Start
		if n.Repeat != "" {
			start = n.next(now)
		}
		if st == "scheduled" && (start.IsZero() || start.Sub(now) > 7*24*time.Hour) || st == "resolved" && (n.Announce || now.Sub(n.End) > 7*24*time.Hour) {
			continue
		}
		out = append(out, newNoticeView(n, now))
	}
	slices.SortStableFunc(out, func(a, b noticeView) int {
		return map[bool]int{true: 0, false: 1}[a.Announce] - map[bool]int{true: 0, false: 1}[b.Announce]
	})
	return out
}

func noticeWhen(n Notice, now time.Time) string {
	const f = "Jan 2 15:04 UTC"
	if n.Repeat != "" {
		loc := n.loc()
		from := n.Start.In(loc)
		days := "Daily"
		if n.Repeat == "weekly" {
			var ds []string
			for _, d := range n.Days {
				ds = append(ds, d.String()[:3])
			}
			days = "Every " + strings.Join(ds, ", ")
		}
		s := fmt.Sprintf("%s %s–%s (%s)", days, from.Format("15:04"), from.Add(n.Length).Format("15:04"), loc)
		if nx := n.next(now); !nx.IsZero() && !n.Active(now) {
			s += " · next " + nx.UTC().Format(f)
		}
		if !n.End.IsZero() {
			s += " · until " + n.End.UTC().Format("Jan 2 2006")
		}
		return s
	}
	s := n.Start.UTC().Format(f)
	if !n.End.IsZero() {
		s += " – " + n.End.UTC().Format(f)
	}
	return s
}

// dateInput is the format of <input type="datetime-local">, read as UTC (or in the notice's time zone).
const dateInput = "2006-01-02T15:04"

func (s *server) postNotice(r *http.Request, p *page) (string, error) {
	id := r.FormValue("id")
	now := time.Now().UTC().Truncate(time.Minute)
	switch r.FormValue("action") {
	case "delete":
		return "deleted", s.m.edit(func() error {
			s.m.notices = slices.DeleteFunc(s.m.notices, func(n Notice) bool { return n.ID == id })
			return nil
		})
	case "resolve":
		var n Notice
		err := s.m.edit(func() error {
			if i := slices.IndexFunc(s.m.notices, func(n Notice) bool { return n.ID == id }); i >= 0 {
				x := &s.m.notices[i]
				x.End = now
				if !x.Maintenance && !x.Announce && x.Progress() != "resolved" {
					x.Updates = append(x.Updates, NoticeUpdate{now, "resolved", "This incident has been resolved."})
				}
				n = *x
			}
			return nil
		})
		if err == nil && n.ID != "" {
			s.m.tellSubscribers(n, "resolved")
		}
		return "saved", err
	case "update": // a new entry on an incident's timeline
		st, text := r.FormValue("status"), strings.TrimSpace(r.FormValue("update"))
		if !slices.Contains(updateStatuses, st) || text == "" {
			return "", errors.New("an update needs a status and some text")
		}
		var n Notice
		err := s.m.edit(func() error {
			i := slices.IndexFunc(s.m.notices, func(n Notice) bool { return n.ID == id })
			if i < 0 {
				return errors.New("incident not found")
			}
			x := &s.m.notices[i]
			x.Updates = append(x.Updates, NoticeUpdate{now, st, text})
			if st == "resolved" && x.End.IsZero() {
				x.End = now
			} else if st != "resolved" && !x.End.IsZero() && x.Repeat == "" {
				x.End = time.Time{} // reopened
			}
			n = *x
			return nil
		})
		if err == nil {
			s.m.tellSubscribers(n, "updated")
		}
		return "saved", err
	}
	kind := r.FormValue("kind")
	n := Notice{ID: id, Title: strings.TrimSpace(r.FormValue("title")), Body: strings.TrimSpace(r.FormValue("body")),
		Maintenance: kind == "maintenance", Announce: kind == "announcement", Groups: r.PostForm["groups"]}
	if n.Announce {
		n.Level = map[bool]string{true: "warning", false: "info"}[r.FormValue("level") == "warning"]
	}
	if r.FormValue("scope") == "all" {
		n.Groups = nil
	}
	var errs []error
	if n.Maintenance {
		n.Repeat, n.TZ = r.FormValue("repeat"), strings.TrimSpace(r.FormValue("tz"))
		if n.Repeat != "" {
			if _, err := time.LoadLocation(n.TZ); err != nil {
				errs = append(errs, fmt.Errorf("time zone %q is unknown: use a name like Europe/Berlin", n.TZ))
			}
			if d, err := time.ParseDuration(strings.TrimSpace(r.FormValue("length"))); err != nil || d <= 0 {
				errs = append(errs, errors.New("each window needs a length like 2h or 30m"))
			} else {
				n.Length = d
			}
			for _, v := range r.PostForm["days"] {
				var d int
				if _, err := fmt.Sscan(v, &d); err == nil && d >= 0 && d <= 6 {
					n.Days = append(n.Days, time.Weekday(d))
				}
			}
		}
	}
	loc := n.loc()
	at := func(k string) time.Time {
		v := strings.TrimSpace(r.FormValue(k))
		if v == "" {
			return time.Time{}
		}
		t, err := time.ParseInLocation(dateInput, v, loc)
		if err != nil {
			errs = append(errs, errors.New("dates must look like 2026-01-31T14:00"))
		}
		return t.UTC()
	}
	n.Start, n.End = at("start"), at("end")
	// an edit keeps the incident's timeline
	s.m.mu.Lock()
	if i := slices.IndexFunc(s.m.notices, func(x Notice) bool { return x.ID == n.ID }); n.ID != "" && i >= 0 {
		n.Updates = s.m.notices[i].Updates
	}
	s.m.mu.Unlock()
	p.Form, p.Notice = true, n
	if len(errs) > 0 {
		return "", errs[0]
	}
	if err := n.validate(now); err != nil {
		return "", err
	}
	isNew := false
	err := s.m.edit(func() error {
		if i := slices.IndexFunc(s.m.notices, func(x Notice) bool { return x.ID == n.ID }); n.ID != "" && i >= 0 {
			s.m.notices[i] = n
		} else {
			n.ID, isNew = newID(), true
			s.m.notices = append(s.m.notices, n)
		}
		return nil
	})
	if err == nil && isNew {
		s.m.tellSubscribers(n, "new")
	}
	return "saved", err
}

// validate checks a notice and fills in its start (now when empty).
func (n *Notice) validate(now time.Time) error {
	n.Title, n.Body = strings.TrimSpace(n.Title), strings.TrimSpace(n.Body)
	if n.Maintenance && n.Announce {
		return errors.New("a notice is maintenance or an announcement, not both")
	}
	if n.Repeat != "" && !n.Maintenance {
		return errors.New("only maintenance can repeat")
	}
	if _, err := time.LoadLocation(n.TZ); err != nil {
		return fmt.Errorf("time zone %q is unknown: use a name like Europe/Berlin", n.TZ)
	}
	for _, u := range n.Updates {
		if !slices.Contains(updateStatuses, u.Status) {
			return fmt.Errorf("update status must be one of %s", strings.Join(updateStatuses, ", "))
		}
	}
	switch {
	case n.Title == "":
		return errors.New("title is required")
	case n.Repeat != "" && n.Repeat != "daily" && n.Repeat != "weekly":
		return errors.New("repeat must be once, daily or weekly")
	case n.Repeat != "" && n.Length <= 0:
		return errors.New("each window needs a length like 2h or 30m")
	case n.Repeat == "weekly" && len(n.Days) == 0:
		return errors.New("pick the days the weekly window repeats on")
	case n.Repeat == "daily" && n.Length > 24*time.Hour, n.Repeat == "weekly" && n.Length > 7*24*time.Hour:
		return errors.New("a window can't be longer than the time between two windows")
	case n.Repeat != "" && n.Start.IsZero():
		return errors.New("give the start of the first window")
	case n.Maintenance && n.Repeat == "" && (n.Start.IsZero() || n.End.IsZero()):
		return errors.New("maintenance needs a start and an end")
	case !n.End.IsZero() && !n.Start.IsZero() && !n.End.After(n.Start):
		return errors.New("the end must be after the start")
	}
	if n.Start.IsZero() {
		n.Start = now
	}
	if n.Announce && !slices.Contains([]string{"info", "warning"}, n.Level) {
		n.Level = "info"
	}
	return nil
}

// feed serves a dashboard's notices and monitor outages as Atom, with the same access rules as the page.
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
	base := s.base(r)
	now := time.Now()
	f := struct {
		XMLName xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
		Title   string   `xml:"title"`
		ID      string   `xml:"id"`
		Link    link     `xml:"link"`
		Updated string   `xml:"updated"`
		Entries []entry  `xml:"entry"`
	}{Title: d.Title, ID: base + "/d/" + d.Slug, Link: link{base + "/d/" + d.Slug}, Updated: now.UTC().Format(time.RFC3339)}
	for _, n := range s.m.noticesFor(d.Groups, now) {
		upd := n.Start
		if n.End.After(upd) && n.State == "resolved" {
			upd = n.End
		}
		sum := n.When + "\n\n" + n.Body
		for _, u := range n.Timeline {
			upd = later(upd, u.Time)
			sum += "\n\n" + u.Time.UTC().Format("Jan 2 15:04 UTC") + " · " + u.Status + ": " + u.Text
		}
		f.Entries = append(f.Entries, entry{Title: "[" + n.State + " " + n.Kind() + "] " + n.Title, ID: base + "/notice/" + n.ID,
			Updated: upd.UTC().Format(time.RFC3339), Summary: sum})
	}
	for _, ev := range s.m.outages(d, now.Add(-7*24*time.Hour)) {
		f.Entries = append(f.Entries, entry{Title: ev.Group + "/" + ev.Name + " is " + ev.Status, ID: base + "/m/" + ev.Key + "#" + ev.Time.UTC().Format(time.RFC3339),
			Updated: ev.Time.UTC().Format(time.RFC3339), Summary: ev.Group + "/" + ev.Name + " became " + ev.Status + " at " + ev.Time.UTC().Format("Jan 2 15:04 UTC")})
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	w.Write([]byte(xml.Header))
	xml.NewEncoder(w).Encode(f)
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func scheme(https bool) string { return map[bool]string{true: "https", false: "http"}[https] }
