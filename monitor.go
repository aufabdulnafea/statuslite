package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// blockPrivate mirrors Settings.BlockPrivate for guard, which runs outside the lock.
var blockPrivate atomic.Bool

func cmpInt(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

const maxResults = 100

type Result struct {
	Time     time.Time     `json:"t"`
	Success  bool          `json:"ok"`
	Duration time.Duration `json:"d"`
	Error    string        `json:"e,omitempty"`
	Warn     string        `json:"w,omitempty"` // passed, but degraded (slow, certificate or domain expiring soon)
	Cert     time.Time     `json:"-"`           // TLS certificate expiry seen by this check
	Domain   time.Time     `json:"-"`           // domain registration expiry seen by this check
}

type state struct {
	Results    []Result
	Days       []day // one per UTC day with checks, for long-run uptime
	Fail       int
	Succ       int
	Alerting   bool
	LastAlert  time.Time // last DOWN alert, for reminders
	Started    time.Time `json:",omitzero"`  // push: the job reported its start and has not finished yet
	Cert       time.Time `json:",omitzero"`  // latest TLS certificate expiry seen
	Domain     time.Time `json:",omitzero"`  // latest domain registration expiry seen
	Warns      int       `json:",omitempty"` // degraded results in a row
	Clean      int       `json:",omitempty"` // results in a row that passed without a warning
	DegAlert   bool      `json:",omitempty"` // a DEGRADED alert is open
	LastStatus string    `json:",omitempty"` // up, down or degraded: for the change log
}

type day struct {
	Date  string `json:"date"` // UTC, 2006-01-02
	OK, N int
}

const keepDays = 90

// count adds r to its day's uptime tally.
func (s *state) count(r Result) {
	d := r.Time.UTC().Format(time.DateOnly)
	if n := len(s.Days); n == 0 || s.Days[n-1].Date != d {
		s.Days = append(s.Days, day{Date: d})
		s.Days = s.Days[max(0, len(s.Days)-keepDays):]
	}
	last := &s.Days[len(s.Days)-1]
	last.N++
	if r.Success {
		last.OK++
	}
}

// uptime is the share of good checks over the last n days, or "" without data.
func (s *state) uptime(now time.Time, n int) string {
	from := now.UTC().AddDate(0, 0, 1-n).Format(time.DateOnly)
	ok, total := 0, 0
	for _, d := range s.Days {
		if d.Date >= from {
			ok, total = ok+d.OK, total+d.N
		}
	}
	if total == 0 {
		return ""
	}
	return fmt.Sprintf("%.2f%%", 100*float64(ok)/float64(total))
}

type Endpoint struct {
	EndpointCfg
	Key string
	state
	running  bool
	next     time.Time
	added    time.Time
	regional map[string]Result // latest result from each probe region
}

type Settings struct {
	Title             string `json:"title"`
	AllowRegistration bool   `json:"allow_registration"`
	SessionSecret     string `json:"session_secret"`
	URL               string `json:"url"` // public address for links in emails
	SMTP              SMTP   `json:"smtp"`
	BlockPrivate      bool   `json:"block_private"`      // checks and alert channels may not reach private addresses
	LinkKey           string `json:"link_key,omitempty"` // signs unsubscribe links
}

// db is the data file. shortcut: everything in one JSON file (last 100 results per monitor); move to SQLite for long history.
type db struct {
	V           int          `json:"v"`
	Settings    Settings     `json:"settings"`
	Users       []User       `json:"users"`
	Dashboards  []Dashboard  `json:"dashboards"`
	Notifiers   []Notifier   `json:"notifiers"`
	Notices     []Notice     `json:"notices"`
	Subscribers []Subscriber `json:"subscribers,omitempty"`
	Tokens      []APIToken   `json:"tokens"`
	Audit       []Audit      `json:"audit"`
	Endpoints   []struct {
		Cfg   EndpointCfg `json:"cfg"`
		State state       `json:"state"`
	} `json:"endpoints"`
}

// Monitor owns all app data; every field below mu is guarded by it.
type Monitor struct {
	mu          sync.Mutex
	saveMu      sync.Mutex
	path        string
	settings    Settings
	users       []User
	dashboards  []Dashboard
	notifiers   []Notifier
	notices     []Notice
	subscribers []Subscriber
	tokens      []APIToken
	audit       []Audit
	eps         []*Endpoint
	byKey       map[string]*Endpoint
	started     time.Time
	client      *http.Client
	notify      func(Event)   // called with mu held: must not block
	sem         chan struct{} // limits checks in flight
	hist        *history      // long history; nil without a data file
	hub         hub           // live-update subscribers
	managed     bool          // monitors, dashboards and channels come from the config file
	dirty       atomic.Bool   // results changed since the last save
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func newToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// newMonitor seeds data from the config; load() replaces it when a data file exists.
func newMonitor(cfg *Config) *Monitor {
	m := &Monitor{byKey: map[string]*Endpoint{}, started: time.Now(), client: &http.Client{Transport: transport(false)},
		settings: Settings{Title: "Upbeat"}, dashboards: cfg.Dashboards, sem: make(chan struct{}, cmpInt(cfg.Concurrency, 32))}
	m.notify = m.broadcast
	for _, u := range cfg.Users {
		u.Admin = true
		m.users = append(m.users, u)
	}
	for _, n := range cfg.Notifiers {
		if n.ID == "" {
			n.ID = n.Name
		}
		m.notifiers = append(m.notifiers, n)
	}
	if cfg.Telegram.Token != "" {
		m.notifiers = append(m.notifiers, Notifier{ID: newID(), Name: "Telegram", Type: "telegram", Token: cfg.Telegram.Token, To: cfg.Telegram.ChatID})
	}
	for _, c := range append(append([]EndpointCfg{}, cfg.Endpoints...), cfg.ExternalEndpoints...) {
		c.ID = newID()
		m.eps = append(m.eps, &Endpoint{EndpointCfg: c})
	}
	m.reindex()
	return m
}

func (m *Monitor) reindex() {
	m.byKey = map[string]*Endpoint{}
	for _, e := range m.eps {
		e.Key = key(e.Group, e.Name)
		m.byKey[e.Key] = e
	}
}

func (m *Monitor) find(id string) *Endpoint {
	for _, e := range m.eps {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// edit runs f under the lock and saves when it succeeds.
func (m *Monitor) edit(f func() error) error {
	m.mu.Lock()
	err := f()
	m.mu.Unlock()
	if err != nil {
		return err
	}
	return m.save()
}

// editUser runs f on the named user under the lock and saves when it succeeds.
func (m *Monitor) editUser(name string, f func(*User) error) error {
	return m.edit(func() error {
		i := slices.IndexFunc(m.users, func(u User) bool { return u.Name == name })
		if i < 0 {
			return errors.New("user not found")
		}
		return f(&m.users[i])
	})
}

// useCode accepts an authenticator code for the user, once: a code seen before is refused.
// A recovery code works too, once.
func (m *Monitor) useCode(name, code string) error {
	return m.editUser(name, func(u *User) error {
		if h := hashToken(strings.ToLower(strings.TrimSpace(code))); u.TOTP != "" && slices.Contains(u.Recovery, h) {
			u.Recovery = slices.DeleteFunc(u.Recovery, func(x string) bool { return x == h })
			return nil
		}
		step := totpMatch(u.TOTP, code)
		if u.TOTP == "" || step == 0 || step <= u.TOTPStep {
			return errors.New("That code didn't work. Enter the newest 6-digit code from your authenticator app.")
		}
		u.TOTPStep = step
		return nil
	})
}

// run checks until ctx ends. First checks are spread over up to a minute, so a restart doesn't fire them all at once.
func (m *Monitor) run(ctx context.Context) {
	now := time.Now()
	m.mu.Lock()
	for _, e := range m.eps {
		if e.Interval > 0 {
			e.next = now.Add(time.Duration(mrand.Int64N(int64(min(e.Interval, time.Minute)))))
		}
	}
	m.mu.Unlock()
	every(ctx, time.Second, m.tick)
}

// pushEvery is how often a push monitor's heartbeat is checked: often enough to notice a miss quickly.
func pushEvery(hb time.Duration) time.Duration { return min(max(hb/4, 5*time.Second), time.Minute) }

// tick starts every check that is due; each monitor runs at most one check at a time.
func (m *Monitor) tick() {
	now := time.Now()
	type job struct {
		e   *Endpoint
		cfg EndpointCfg // copied under the lock: admin edits replace e.EndpointCfg concurrently
	}
	var due []job
	m.mu.Lock()
	for _, e := range m.eps {
		if e.Paused || e.running || now.Before(e.next) {
			continue
		}
		if e.Kind() == "push" {
			e.next = now.Add(pushEvery(e.Heartbeat))
		} else {
			e.next = now.Add(e.interval())
			e.running = true
		}
		due = append(due, job{e, e.EndpointCfg})
	}
	m.mu.Unlock()
	for _, j := range due {
		e, cfg := j.e, j.cfg
		if cfg.Kind() == "push" {
			m.checkHeartbeat(e, now)
			continue
		}
		go func() {
			var r Result
			if cfg.Kind() == "group" {
				r = m.groupResult(e, &cfg)
			} else if cfg.local() {
				m.sem <- struct{}{}
				r = check(m.client, &cfg)
				<-m.sem
			}
			if len(cfg.Regions) > 0 && cfg.Kind() != "group" {
				r = m.combine(e, &cfg, r, now)
			}
			m.record(e, r)
			m.mu.Lock()
			e.running = false
			m.mu.Unlock()
		}()
	}
}

// groupResult judges a group monitor from the latest results of the group's other monitors.
func (m *Monitor) groupResult(self *Endpoint, cfg *EndpointCfg) Result {
	g := strings.TrimSpace(strings.TrimPrefix(cfg.URL, "group://"))
	m.mu.Lock()
	defer m.mu.Unlock()
	r := Result{Time: time.Now()}
	var down, waiting []string
	total, up := 0, 0
	for _, e := range m.eps {
		if e == self || e.Group != g || e.Paused {
			continue
		}
		total++
		switch n := len(e.Results); {
		case n == 0:
			waiting = append(waiting, e.Name)
		case e.Results[n-1].Success:
			up++
		default:
			down = append(down, e.Name)
		}
	}
	need := cmpInt(cfg.MinUp, total)
	switch {
	case total == 0:
		r.Error = "group " + g + " has no active monitors"
	case up >= need:
		r.Success = true
		if len(down) > 0 && cfg.Degrade {
			r.Warn = fmt.Sprintf("%d of %d down: %s", len(down), total, strings.Join(down, ", "))
		}
	case len(waiting) > 0 && up+len(waiting) >= need:
		r.Success = true // members are still starting up
	default:
		r.Error = fmt.Sprintf("%d of %d up, need %d; down: %s", up, total, need, strings.Join(down, ", "))
	}
	return r
}

// interval is the time to the next check: RetryInterval while a failure is being confirmed. mu must be held.
func (e *Endpoint) interval() time.Duration {
	need := 3
	if e.Alert != nil {
		need = e.Alert.FailureThreshold
	}
	if e.RetryInterval > 0 && e.Fail > 0 && e.Fail < need {
		return e.RetryInterval
	}
	return e.Interval
}

func every(ctx context.Context, d time.Duration, f func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		f()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Monitor) checkHeartbeat(e *Endpoint, now time.Time) {
	m.mu.Lock()
	last := m.started
	if e.added.After(last) {
		last = e.added
	}
	if n := len(e.Results); n > 0 {
		last = e.Results[n-1].Time
	}
	hb, started, maxRun := e.Heartbeat, e.Started, e.MaxResponseTime
	if !started.IsZero() && maxRun > 0 && now.Sub(started) > maxRun {
		e.Started = time.Time{} // report a stuck run once
	}
	m.mu.Unlock()
	switch {
	case !started.IsZero() && maxRun > 0 && now.Sub(started) > maxRun:
		m.record(e, Result{Time: now, Duration: now.Sub(started), Error: "started " + started.UTC().Format("15:04:05 UTC") + " but did not finish within " + fmtDur(maxRun)})
	case now.Sub(last) > hb:
		m.record(e, Result{Time: now, Error: "no push within heartbeat " + fmtDur(hb)})
	}
}

func (m *Monitor) record(e *Endpoint, r Result) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dirty.Store(true)
	e.Results = append(e.Results, r)
	if len(e.Results) > maxResults {
		e.Results = e.Results[len(e.Results)-maxResults:]
	}
	e.count(r)
	if !r.Cert.IsZero() {
		e.Cert = r.Cert
	}
	if !r.Domain.IsZero() {
		e.Domain = r.Domain
	}
	if r.Success {
		e.Succ, e.Fail = e.Succ+1, 0
	} else {
		e.Fail, e.Succ = e.Fail+1, 0
	}
	if r.Success && r.Warn != "" {
		e.Warns, e.Clean = e.Warns+1, 0
	} else {
		e.Warns, e.Clean = 0, map[bool]int{true: e.Clean + 1}[r.Success]
	}
	if st := statusOf(r); st != e.LastStatus {
		if e.LastStatus != "" || st != "up" { // the first "up" of a new monitor is no news
			m.hist.event(e.ID, r.Time, st, r.Error+r.Warn)
		}
		e.LastStatus = st
		m.changed()
	}
	m.hist.result(e.ID, r)
	a := e.Alert
	if a == nil || m.inMaintenance(e.Group, r.Time) { // planned work: no alerts, and none owed afterwards
		return
	}
	ev := Event{Group: e.Group, Name: e.Name, Channels: a.Channels, Description: a.Description}
	switch {
	case !e.Alerting && e.Fail >= a.FailureThreshold:
		e.Alerting, e.LastAlert, e.DegAlert = true, r.Time, false
		ev.Down, ev.Error = true, r.Error
	case e.Alerting && !r.Success && a.Remind > 0 && r.Time.Sub(e.LastAlert) >= a.Remind:
		e.LastAlert = r.Time
		ev.Down, ev.Error, ev.Note = true, r.Error, "is still DOWN"
	case e.Alerting && e.Succ >= a.SuccessThreshold:
		e.Alerting = false
		if a.NoResolved {
			return
		}
	case a.OnDegraded && !e.Alerting && !e.DegAlert && e.Warns >= a.FailureThreshold:
		e.DegAlert = true
		ev.Degraded, ev.Error = true, r.Warn
	case e.DegAlert && e.Clean >= a.SuccessThreshold:
		e.DegAlert = false
		if a.NoResolved {
			return
		}
		ev.Note = "is no longer degraded"
	default:
		return
	}
	m.notify(ev)
}

// settle closes an open alert on a monitor that stops being checked or alerting, so channels don't stay on DOWN. mu must be held.
func (m *Monitor) settle(e *Endpoint, note string) {
	if (e.Alerting || e.DegAlert) && (e.Alert == nil || !e.Alert.NoResolved) {
		ev := Event{Group: e.Group, Name: e.Name, Note: note}
		if e.Alert != nil {
			ev.Channels = e.Alert.Channels
		}
		m.notify(ev)
	}
	e.Alerting, e.DegAlert, e.Fail, e.Succ, e.Warns, e.Clean = false, false, 0, 0, 0, 0
}

// broadcast sends an alert to every enabled channel (or the event's channels) in the background.
func (m *Monitor) broadcast(ev Event) {
	log.Print("alert: ", ev.Text())
	if !ev.Test {
		go m.alertSubscribers(ev)
	}
	for _, n := range m.notifiers {
		if n.Disabled || len(ev.Channels) > 0 && !slices.Contains(ev.Channels, n.ID) {
			continue
		}
		go func() {
			if err := m.sendTo(n, ev); err != nil {
				log.Printf("notify %s (%s): %v", n.Name, n.Type, err)
			}
		}()
	}
}

// sendTo sends ev to n and records the outcome on the stored channel, for the admin list. mu must not be held.
func (m *Monitor) sendTo(n Notifier, ev Event) error {
	deliver := func() error {
		if n.Type == "email" {
			return m.mail(n.To, alertEmail(ev))
		}
		return send(n, ev)
	}
	err := deliver()
	for i := 0; err != nil && !ev.Test && i < len(retryDelays); i++ { // a test reports at once; a real alert must get through
		time.Sleep(retryDelays[i])
		err = deliver()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := slices.IndexFunc(m.notifiers, func(x Notifier) bool { return x.ID == n.ID }); i >= 0 {
		m.notifiers[i].LastSent, m.notifiers[i].LastError = time.Now(), ""
		if err != nil {
			m.notifiers[i].LastError = err.Error()
		}
	}
	return err
}

// retryDelays are the pauses before each retry of a failed alert.
var retryDelays = []time.Duration{5 * time.Second, 30 * time.Second}

func (m *Monitor) save() error {
	m.saveMu.Lock() // one writer at a time on the tmp file
	defer m.saveMu.Unlock()
	m.mu.Lock()
	m.dirty.Store(false)
	d := db{V: 2, Settings: m.settings, Users: m.users, Dashboards: m.dashboards, Notifiers: m.notifiers, Notices: m.notices, Tokens: m.tokens, Audit: m.audit, Subscribers: m.subscribers}
	d.Endpoints = make([]struct {
		Cfg   EndpointCfg `json:"cfg"`
		State state       `json:"state"`
	}, len(m.eps))
	for i, e := range m.eps {
		d.Endpoints[i].Cfg, d.Endpoints[i].State = e.EndpointCfg, e.state
	}
	data, err := json.Marshal(d)
	m.mu.Unlock()
	if err != nil || m.path == "" {
		return err
	}
	tmp := m.path + ".tmp"
	err = os.WriteFile(tmp, data, 0o600)
	if err == nil {
		err = os.Rename(tmp, m.path)
	}
	if err != nil {
		m.dirty.Store(true) // try again next minute
	}
	return err
}

// load reads the data file. A missing file keeps the config seed; an old (v1) state file adds its history to it.
func (m *Monitor) load(path string) error {
	m.path = path
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return m.save()
	} else if err != nil {
		return err
	}
	var v struct{ V int }
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if v.V == 0 {
		var s map[string]state
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		for k, st := range s {
			if e := m.byKey[k]; e != nil {
				e.state = st
			}
		}
		return nil
	}
	var d db
	if err := json.Unmarshal(data, &d); err != nil {
		return err
	}
	m.settings, m.users, m.dashboards, m.notifiers, m.eps = d.Settings, d.Users, d.Dashboards, d.Notifiers, nil
	m.notices, m.tokens, m.audit, m.subscribers = d.Notices, d.Tokens, d.Audit, d.Subscribers
	blockPrivate.Store(m.settings.BlockPrivate)
	for _, x := range d.Endpoints {
		if len(x.State.Days) == 0 { // data from before daily totals: start them from the recent results
			for _, r := range x.State.Results {
				x.State.count(r)
			}
		}
		m.eps = append(m.eps, &Endpoint{EndpointCfg: x.Cfg, state: x.State})
	}
	m.reindex()
	return nil
}

func (m *Monitor) groups() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range m.eps {
		if !seen[e.Group] {
			seen[e.Group] = true
			out = append(out, e.Group)
		}
	}
	sort.Strings(out)
	return out
}

// statusOf is "up", "down" or "degraded" (passed with a warning).
func statusOf(r Result) string {
	switch {
	case !r.Success:
		return "down"
	case r.Warn != "":
		return "degraded"
	}
	return "up"
}

type bar struct {
	OK, Warn bool
	Title    string // empty for a slot with no check yet
}

type epView struct {
	ID, Key, Name, Kind, Target, Status, Uptime, UptimeHelp, Avg, Last, Error, Spark string
	Paused, Alert                                                                    bool
	Tags                                                                             []string
	Bars                                                                             []bar
	Manage                                                                           string // dashboard path when the viewer is an admin
	Lang                                                                             string // visitor's language
	Days                                                                             []dayBar
	Warn                                                                             string
}

type groupView struct {
	Name      string
	Endpoints []epView
	Down      int
}

type summary struct{ Up, Down, Degraded, Unknown, Total int }

func (s summary) State() string {
	switch {
	case s.Down > 0:
		return "down"
	case s.Up == 0:
		return "unknown"
	case s.Degraded > 0:
		return "degraded"
	}
	return "up"
}

const barCount = 60

// view renders what dashboard d shows (its groups, or all; its tags); details=false hides error text and targets
// (they can name internal hosts) from everyone but admins.
func (m *Monitor) view(d Dashboard, details bool) ([]groupView, summary) {
	m.mu.Lock()
	defer m.mu.Unlock()
	groups := d.Groups
	if len(groups) == 0 {
		groups = m.groups()
	}
	var out []groupView
	var sum summary
	now := time.Now()
	for _, g := range groups {
		gv := groupView{Name: g}
		for _, e := range m.eps {
			if e.Group != g || !d.shows(e) {
				continue
			}
			v := epView{ID: e.ID, Key: e.Key, Name: e.Name, Kind: e.Kind(), Status: "unknown", Paused: e.Paused, Alert: e.Alert != nil, Tags: e.Tags}
			if details {
				v.Target = e.Target()
			}
			if n := len(e.Results); n > 0 {
				total := time.Duration(0)
				for _, r := range e.Results {
					total += r.Duration
				}
				last := e.Results[n-1]
				v.Status = statusOf(last)
				v.Uptime = cmp(e.uptime(now, 30), "–")
				v.UptimeHelp = "Today " + cmp(e.uptime(now, 1), "–") + " · 7 days " + cmp(e.uptime(now, 7), "–") + " · 30 days " + v.Uptime
				v.Avg = (total / time.Duration(n)).Round(time.Millisecond).String()
				v.Last = last.Time.UTC().Format("Jan 2 15:04 UTC")
				if details {
					v.Error, v.Warn = last.Error, last.Warn
				}
				recent := e.Results[max(0, n-barCount):]
				if d.DailyBars {
					v.Days = dayBars(e.Days, now, 90)
				} else {
					v.Bars = make([]bar, barCount-len(recent), barCount) // empty slots keep every row's bars aligned
					for _, r := range recent {
						t := r.Time.UTC().Format("Jan 2 15:04:05") + " · " + r.Duration.Round(time.Millisecond).String()
						if details && r.Error+r.Warn != "" {
							t += " · " + r.Error + r.Warn
						}
						v.Bars = append(v.Bars, bar{r.Success, r.Warn != "", t})
					}
				}
				v.Spark = spark(recent)
			}
			if m.inMaintenance(e.Group, now) {
				v.Status = "maintenance"
			}
			if e.Paused {
				v.Status = "paused"
			}
			switch v.Status {
			case "up":
				sum.Up++
			case "degraded":
				sum.Up++
				sum.Degraded++
			case "down":
				sum.Down++
				gv.Down++
			default:
				sum.Unknown++
			}
			sum.Total++
			gv.Endpoints = append(gv.Endpoints, v)
		}
		if len(gv.Endpoints) > 0 || len(d.Tags) == 0 {
			out = append(out, gv)
		}
	}
	return out, sum
}

// spark returns SVG polyline points (viewBox 0 0 100 24) of response times.
func spark(rs []Result) string {
	if len(rs) < 2 {
		return ""
	}
	hi := time.Millisecond
	for _, r := range rs {
		hi = max(hi, r.Duration)
	}
	var b strings.Builder
	for i, r := range rs {
		fmt.Fprintf(&b, "%.1f,%.1f ", 100*float64(i)/float64(len(rs)-1), 22-20*float64(r.Duration)/float64(hi))
	}
	return strings.TrimSpace(b.String())
}
