package main

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"html"
	"html/template"
	"math"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// visible reports whether viewer u (nil = anonymous) may see monitor e, and its targets and errors. mu must be held.
func (m *Monitor) visible(e *Endpoint, u *User) (see, details bool) {
	if u != nil {
		return true, u.Admin
	}
	for _, d := range m.dashboards {
		if d.Public && d.shows(e) {
			return true, false
		}
	}
	return false, false
}

// chart is a response-time line chart, drawn as SVG on the server (no chart library, so the CSP stays strict).
type chart struct {
	Line, Area   string   // polyline points in a 1000×200 box
	Fails        []rect   // periods with failed checks
	YLabels      []label  // response time scale
	XLabels      []label  // time axis
	Points       []cpoint // hover targets
	Empty        bool
	Range, Title string
}

type rect struct{ X, W float64 }
type label struct {
	Pos  float64
	Text string
}
type cpoint struct {
	X, Y  float64
	Title string
}

var chartRanges = map[string]struct {
	span, size time.Duration
}{
	"24h": {24 * time.Hour, 15 * time.Minute},
	"7d":  {7 * 24 * time.Hour, time.Hour},
	"30d": {30 * 24 * time.Hour, 6 * time.Hour},
	"90d": {90 * 24 * time.Hour, 24 * time.Hour},
}

// makeChart buckets the history of monitor id over rng ("24h", "7d", "30d" or "90d").
func (m *Monitor) makeChart(id, rng string, fallback []Result, now time.Time) chart {
	cr, ok := chartRanges[rng]
	if !ok {
		rng, cr = "24h", chartRanges["24h"]
	}
	from := now.Add(-cr.span).Truncate(cr.size)
	var bs []bucket
	if cr.size < time.Hour || m.hist == nil { // finer than the hourly totals: from single results
		rs := fallback
		if m.hist != nil {
			rs = m.hist.raw(id, from, 5000)
		}
		for _, r := range rs {
			if r.Time.Before(from) {
				continue
			}
			start := from.Add(r.Time.Sub(from).Truncate(cr.size))
			if len(bs) == 0 || !bs[len(bs)-1].Start.Equal(start) {
				bs = append(bs, bucket{Start: start})
			}
			b := &bs[len(bs)-1]
			b.N++
			if r.Success {
				b.OK++
				b.sumUs += r.Duration.Microseconds()
				b.maxUs = max(b.maxUs, r.Duration.Microseconds())
			}
		}
		for i := range bs {
			if bs[i].OK > 0 {
				bs[i].Avg = time.Duration(bs[i].sumUs/int64(bs[i].OK)) * time.Microsecond
			}
			bs[i].Max = time.Duration(bs[i].maxUs) * time.Microsecond
		}
	} else {
		bs = m.hist.buckets(id, from, cr.size)
	}
	c := chart{Range: rng, Title: map[string]string{"24h": "last 24 hours", "7d": "last 7 days", "30d": "last 30 days", "90d": "last 90 days"}[rng]}
	if len(bs) == 0 {
		c.Empty = true
		return c
	}
	hi := time.Millisecond
	for _, b := range bs {
		hi = max(hi, b.Avg)
	}
	hi = niceCeil(hi)
	span := float64(now.Sub(from))
	x := func(t time.Time) float64 { return math.Round(1000*float64(t.Sub(from))/span*10) / 10 }
	y := func(d time.Duration) float64 { return math.Round((195-185*float64(d)/float64(hi))*10) / 10 }
	var line strings.Builder
	first, last := -1.0, 0.0
	for _, b := range bs {
		mid := b.Start.Add(cr.size / 2)
		if mid.After(now) {
			mid = now
		}
		if b.OK < b.N {
			c.Fails = append(c.Fails, rect{x(b.Start), max(2, x(b.Start.Add(cr.size))-x(b.Start))})
		}
		if b.OK == 0 {
			continue
		}
		px, py := x(mid), y(b.Avg)
		if first < 0 {
			first = px
		}
		last = px
		fmt.Fprintf(&line, "%.1f,%.1f ", px, py)
		up := 100 * float64(b.OK) / float64(b.N)
		c.Points = append(c.Points, cpoint{px, py, fmt.Sprintf("%s · avg %s · max %s · %.1f%% up (%d checks)",
			b.Start.UTC().Format("Jan 2 15:04"), b.Avg.Round(time.Millisecond), b.Max.Round(time.Millisecond), up, b.N)})
	}
	c.Line = strings.TrimSpace(line.String())
	if c.Line != "" {
		c.Area = fmt.Sprintf("%.1f,195 %s %.1f,195", first, c.Line, last)
	}
	for i := 0; i <= 2; i++ {
		d := hi * time.Duration(i) / 2
		c.YLabels = append(c.YLabels, label{y(d), d.Round(time.Millisecond).String()})
	}
	f := map[string]string{"24h": "15:04", "7d": "Jan 2", "30d": "Jan 2", "90d": "Jan 2"}[rng]
	for i := 0; i <= 4; i++ {
		t := from.Add(time.Duration(float64(now.Sub(from)) * float64(i) / 4))
		c.XLabels = append(c.XLabels, label{x(t), t.UTC().Format(f)})
	}
	return c
}

// niceCeil rounds d up to 1, 2 or 5 times a power of ten milliseconds, for a readable scale.
func niceCeil(d time.Duration) time.Duration {
	ms := float64(d) / float64(time.Millisecond)
	p := math.Pow(10, math.Floor(math.Log10(ms)))
	for _, f := range []float64{1, 2, 5, 10} {
		if ms <= f*p {
			return time.Duration(f * p * float64(time.Millisecond))
		}
	}
	return d
}

// dayBar is one day of the 90-day strip.
type dayBar struct {
	Class, Title string
}

// dayBars is the last n UTC days of uptime, oldest first.
func dayBars(days []day, now time.Time, n int) []dayBar {
	by := map[string]day{}
	for _, d := range days {
		by[d.Date] = d
	}
	out := make([]dayBar, n)
	for i := range n {
		date := now.UTC().AddDate(0, 0, i-n+1).Format(time.DateOnly)
		d, ok := by[date]
		t, _ := time.Parse(time.DateOnly, date)
		switch {
		case !ok || d.N == 0:
			out[i] = dayBar{"none", t.Format("Jan 2") + " · no data"}
		default:
			up := 100 * float64(d.OK) / float64(d.N)
			out[i] = dayBar{map[bool]string{true: "", false: map[bool]string{true: "part", false: "fail"}[up >= 95]}[d.OK == d.N],
				fmt.Sprintf("%s · %.2f%% up · %d checks", t.Format("Jan 2"), up, d.N)}
		}
	}
	return out
}

type monitorView struct {
	epView
	Group                       string
	Uptimes                     [][2]string // period, value
	P95, Avg24                  string
	Cert, Domain                string
	Chart                       chart
	Changes                     []changeView
	Recent                      []Result
	Ranges                      []string
	Interval, Description, Path string
}

type changeView struct {
	Time, Status, Msg string
}

// monitor serves /m/{key}: a monitor's history, for anyone who may see it on a dashboard.
func (s *server) monitor(w http.ResponseWriter, r *http.Request) {
	u := s.user(r)
	now := time.Now()
	s.m.mu.Lock()
	e := s.m.byKey[r.PathValue("key")]
	var see, details bool
	var v monitorView
	var id string
	var days []day
	var recent []Result
	if e != nil {
		see, details = s.m.visible(e, u)
		id, days, recent = e.ID, slices.Clone(e.Days), slices.Clone(e.Results)
		v.Group, v.Interval = e.Group, fmtDur(e.Interval)
		if !e.Cert.IsZero() {
			v.Cert = fmt.Sprintf("%s (in %d days)", e.Cert.UTC().Format("Jan 2 2006"), int(time.Until(e.Cert).Hours()/24))
		}
		if !e.Domain.IsZero() {
			v.Domain = fmt.Sprintf("%s (in %d days)", e.Domain.UTC().Format("Jan 2 2006"), int(time.Until(e.Domain).Hours()/24))
		}
	}
	s.m.mu.Unlock()
	if e == nil || !see {
		if u == nil && e != nil {
			http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusSeeOther)
			return
		}
		s.render(w, r, http.StatusNotFound, "error", page{Title: "Not found", Error: "There is no monitor here."})
		return
	}
	groups, _ := s.m.view(Dashboard{Groups: []string{v.Group}}, details)
	for _, g := range groups {
		for _, x := range g.Endpoints {
			if x.ID == id {
				v.epView = x
			}
		}
	}
	for _, p := range []struct {
		name string
		days int
	}{{"24 hours", 1}, {"7 days", 7}, {"30 days", 30}, {"90 days", 90}, {"1 year", 365}} {
		up := s.m.hist.uptime(id, now.Add(-time.Duration(p.days)*24*time.Hour))
		val := "–"
		if up >= 0 {
			val = fmt.Sprintf("%.3f%%", 100*up)
		} else if s.m.hist == nil && p.days <= 90 {
			s.m.mu.Lock()
			val = cmp(e.uptime(now, p.days), "–")
			s.m.mu.Unlock()
		}
		v.Uptimes = append(v.Uptimes, [2]string{p.name, val})
	}
	if p := s.m.hist.percentile(id, now.Add(-24*time.Hour), 0.95); p > 0 {
		v.P95 = p.Round(time.Millisecond).String()
	}
	if s.m.hist != nil {
		bs := s.m.hist.buckets(id, now.Add(-24*time.Hour).Truncate(time.Hour), 24*time.Hour)
		var sum, n int64
		for _, b := range bs {
			sum, n = sum+b.sumUs, n+int64(b.N)
		}
		if n > 0 {
			v.Avg24 = (time.Duration(sum/n) * time.Microsecond).Round(time.Millisecond).String()
		}
		// day bars from the hourly totals: they outlast the 90 days kept in the data file
		days = nil
		for _, b := range s.m.hist.buckets(id, now.UTC().AddDate(0, 0, -89).Truncate(24*time.Hour), 24*time.Hour) {
			days = append(days, day{Date: b.Start.UTC().Format(time.DateOnly), OK: b.OK, N: b.N})
		}
	}
	v.Days = dayBars(days, now, 90)
	v.Chart = s.m.makeChart(id, r.URL.Query().Get("range"), recent, now)
	v.Ranges = []string{"24h", "7d", "30d", "90d"}
	for _, c := range s.m.hist.changes([]string{id}, now.Add(-90*24*time.Hour), now.Add(time.Minute), 50) {
		cv := changeView{Time: c.Time.UTC().Format("Jan 2 15:04 UTC"), Status: c.Status}
		if details {
			cv.Msg = c.Msg
		}
		v.Changes = append(v.Changes, cv)
	}
	if details {
		slices.Reverse(recent)
		v.Recent = recent[:min(len(recent), 20)]
	}
	v.Path = r.URL.Path
	s.render(w, r, http.StatusOK, "monitor", page{Title: v.Name, User: u, Mon2: &v, Notices: s.m.noticesFor([]string{v.Group}, now),
		Lang: s.lang(r, "")})
}

// report serves a dashboard's monthly availability report (?month=2026-11, ?format=csv).
func (s *server) report(w http.ResponseWriter, r *http.Request) {
	d, ok := s.dashFor(w, r)
	if !ok {
		return
	}
	now := time.Now().UTC()
	month, err := time.Parse("2006-01", r.URL.Query().Get("month"))
	if err != nil {
		month = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	}
	end := month.AddDate(0, 1, 0)
	if end.After(now) {
		end = now
	}
	var rows []reportRow
	s.m.mu.Lock()
	type mon struct{ id, name, group string }
	var mons []mon
	for _, e := range s.m.eps {
		if d.shows(e) {
			mons = append(mons, mon{e.ID, e.Name, e.Group})
		}
	}
	s.m.mu.Unlock()
	period := end.Sub(month)
	for _, mo := range mons {
		rw := reportRow{Name: mo.name, Group: mo.group, Uptime: "–", Downtime: "–", MTTR: "–", MTBF: "–"}
		var n, okc int
		for _, b := range s.m.hist.buckets(mo.id, month, 24*time.Hour) {
			if b.Start.Before(end) {
				n, okc = n+b.N, okc+b.OK
			}
		}
		if n > 0 {
			rw.Uptime = fmt.Sprintf("%.3f%%", 100*float64(okc)/float64(n))
		}
		// outages from the change log: down from a "down" change to the next other change
		evs := s.m.hist.changes([]string{mo.id}, month, end, 10000)
		slices.Reverse(evs)
		down := false
		if prev := s.m.hist.changes([]string{mo.id}, time.Time{}, month, 1); len(prev) > 0 {
			down = prev[0].Status == "down"
		}
		var since time.Time
		if down {
			since = month
		}
		var total time.Duration
		for _, c := range evs {
			switch {
			case c.Status == "down" && !down:
				down, since = true, c.Time
				rw.Incidents++
			case c.Status != "down" && down:
				down = false
				total += c.Time.Sub(since)
			}
		}
		if down {
			total += end.Sub(since)
		}
		if n > 0 || len(evs) > 0 {
			rw.Downtime = total.Round(time.Minute).String()
			if rw.Incidents > 0 {
				rw.MTTR = (total / time.Duration(rw.Incidents)).Round(time.Minute).String()
				rw.MTBF = ((period - total) / time.Duration(rw.Incidents)).Round(time.Minute).String()
			}
		}
		rows = append(rows, rw)
	}
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+d.Slug+`-`+month.Format("2006-01")+`.csv"`)
		cw := csv.NewWriter(w)
		cw.Write([]string{"group", "monitor", "uptime", "downtime", "incidents", "mttr", "mtbf"})
		for _, x := range rows {
			cw.Write([]string{csvSafe(x.Group), csvSafe(x.Name), x.Uptime, x.Downtime, strconv.Itoa(x.Incidents), x.MTTR, x.MTBF})
		}
		cw.Flush()
		return
	}
	var months []string
	for t := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC); len(months) < 13; t = t.AddDate(0, -1, 0) {
		months = append(months, t.Format("2006-01"))
	}
	s.render(w, r, http.StatusOK, "report", page{Title: d.Title + " · " + month.Format("January 2006"), Dash: d, Report: rows, Months: months,
		Month: month.Format("2006-01"), Lang: s.lang(r, d.Lang)})
}

type reportRow struct {
	Name, Group, Uptime, Downtime, MTTR, MTBF string
	Incidents                                 int
}

// csvSafe stops spreadsheet apps from running a cell as a formula.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// dashCSS serves a dashboard's extra style sheet.
func (s *server) dashCSS(w http.ResponseWriter, r *http.Request) {
	d, ok := s.dashFor(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Write([]byte(d.CSS))
}

func cssVersion(css string) string {
	sum := sha256.Sum256([]byte(css))
	return hex.EncodeToString(sum[:4])
}

var (
	mdLink   = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^\s)]+)\)`)
	mdBold   = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	mdItalic = regexp.MustCompile(`\*([^*]+)\*`)
)

// markdown renders a footer: escaped text with [links](https://…), **bold**, *italic* and line breaks.
func markdown(s string) template.HTML {
	h := html.EscapeString(s)
	h = mdLink.ReplaceAllString(h, `<a href="$2" rel="noopener nofollow">$1</a>`)
	h = mdBold.ReplaceAllString(h, `<b>$1</b>`)
	h = mdItalic.ReplaceAllString(h, `<i>$1</i>`)
	return template.HTML(strings.ReplaceAll(h, "\n", "<br>")) // #nosec: built from escaped text
}

// domainCheck answers Caddy's on-demand TLS "ask": 200 when a dashboard uses the domain.
func (s *server) domainCheck(w http.ResponseWriter, r *http.Request) {
	if s.dashByHost(r.URL.Query().Get("domain")) == "" {
		http.NotFound(w, r)
		return
	}
	w.Write([]byte("ok"))
}

// dashByHost is the slug of the dashboard served at host (a custom domain), or "".
func (s *server) dashByHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	for _, d := range s.m.dashboards {
		if d.Domain != "" && d.Domain == host {
			return d.Slug
		}
	}
	return ""
}

var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
