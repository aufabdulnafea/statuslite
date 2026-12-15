package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxResults = 100

type Result struct {
	Time     time.Time     `json:"t"`
	Success  bool          `json:"ok"`
	Duration time.Duration `json:"d"`
	Error    string        `json:"e,omitempty"`
}

type state struct {
	Results  []Result
	Fail     int
	Succ     int
	Alerting bool
}

type Endpoint struct {
	EndpointCfg
	Key string
	state
	running bool
	next    time.Time
	added   time.Time
}

type Settings struct {
	Title             string `json:"title"`
	AllowRegistration bool   `json:"allow_registration"`
	SessionSecret     string `json:"session_secret"`
	URL               string `json:"url"` // public address for links in emails
	SMTP              SMTP   `json:"smtp"`
}

// db is the data file. shortcut: everything in one JSON file (last 100 results per monitor); move to SQLite for long history.
type db struct {
	V          int         `json:"v"`
	Settings   Settings    `json:"settings"`
	Users      []User      `json:"users"`
	Dashboards []Dashboard `json:"dashboards"`
	Notifiers  []Notifier  `json:"notifiers"`
	Endpoints  []struct {
		Cfg   EndpointCfg `json:"cfg"`
		State state       `json:"state"`
	} `json:"endpoints"`
}

// Monitor owns all app data; every field below mu is guarded by it.
type Monitor struct {
	mu         sync.Mutex
	saveMu     sync.Mutex
	path       string
	settings   Settings
	users      []User
	dashboards []Dashboard
	notifiers  []Notifier
	eps        []*Endpoint
	byKey      map[string]*Endpoint
	started    time.Time
	client     *http.Client
	notify     func(Event) // called with mu held: must not block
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
	m := &Monitor{byKey: map[string]*Endpoint{}, started: time.Now(), client: &http.Client{},
		settings: Settings{Title: "Upbeat"}, dashboards: cfg.Dashboards}
	m.notify = m.broadcast
	for _, u := range cfg.Users {
		u.Admin = true
		m.users = append(m.users, u)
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
func (m *Monitor) useCode(name, code string) error {
	return m.editUser(name, func(u *User) error {
		step := totpMatch(u.TOTP, code)
		if u.TOTP == "" || step == 0 || step <= u.TOTPStep {
			return errors.New("That code didn't work. Enter the newest 6-digit code from your authenticator app.")
		}
		u.TOTPStep = step
		return nil
	})
}

func (m *Monitor) run(ctx context.Context) { every(ctx, time.Second, m.tick) }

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
			e.next = now.Add(time.Minute)
		} else {
			e.next = now.Add(e.Interval)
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
			r := check(m.client, &cfg)
			m.record(e, r)
			m.mu.Lock()
			e.running = false
			m.mu.Unlock()
		}()
	}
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

func check(c *http.Client, e *EndpointCfg) Result {
	start := time.Now()
	r := Result{Time: start}
	if e.Kind() == "tcp" {
		conn, err := net.DialTimeout("tcp", strings.TrimPrefix(e.URL, "tcp://"), e.Timeout)
		r.Duration = time.Since(start)
		if err != nil {
			r.Error = err.Error()
			return r
		}
		conn.Close()
		return slow(r, e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), e.Timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.URL, nil) // url validated in normalize
	req.Header.Set("User-Agent", "Upbeat/1")
	resp, err := c.Do(req)
	if err != nil {
		r.Duration, r.Error = time.Since(start), err.Error()
		return r
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	r.Duration = time.Since(start)
	switch {
	case err != nil:
		r.Error = "read body: " + err.Error()
	case resp.StatusCode != e.Status:
		r.Error = fmt.Sprintf("status %d, want %d", resp.StatusCode, e.Status)
	case e.BodyContains != "" && !bytes.Contains(body, []byte(e.BodyContains)):
		r.Error = fmt.Sprintf("body does not contain %q", e.BodyContains)
	default:
		return slow(r, e)
	}
	return r
}

func slow(r Result, e *EndpointCfg) Result {
	if e.MaxResponseTime > 0 && r.Duration > e.MaxResponseTime {
		r.Error = fmt.Sprintf("response time %s > %s", r.Duration.Round(time.Millisecond), fmtDur(e.MaxResponseTime))
	} else {
		r.Success = true
	}
	return r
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
	hb := e.Heartbeat
	m.mu.Unlock()
	if now.Sub(last) > hb {
		m.record(e, Result{Time: now, Error: "no push within heartbeat " + fmtDur(hb)})
	}
}

func (m *Monitor) record(e *Endpoint, r Result) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.Results = append(e.Results, r)
	if len(e.Results) > maxResults {
		e.Results = e.Results[len(e.Results)-maxResults:]
	}
	if r.Success {
		e.Succ, e.Fail = e.Succ+1, 0
	} else {
		e.Fail, e.Succ = e.Fail+1, 0
	}
	a := e.Alert
	switch {
	case a == nil:
	case !e.Alerting && e.Fail >= a.FailureThreshold:
		e.Alerting = true
		m.notify(Event{Group: e.Group, Name: e.Name, Down: true, Error: r.Error})
	case e.Alerting && e.Succ >= a.SuccessThreshold:
		e.Alerting = false
		m.notify(Event{Group: e.Group, Name: e.Name})
	}
}

// broadcast sends an alert to every enabled channel in the background.
func (m *Monitor) broadcast(ev Event) {
	log.Print("alert: ", ev.Text())
	for _, n := range m.notifiers {
		if n.Disabled {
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
	var err error
	if n.Type == "email" {
		err = m.mail(n.To, alertEmail(ev))
	} else {
		err = send(n, ev)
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

func (m *Monitor) save() error {
	m.saveMu.Lock() // one writer at a time on the tmp file
	defer m.saveMu.Unlock()
	m.mu.Lock()
	d := db{V: 2, Settings: m.settings, Users: m.users, Dashboards: m.dashboards, Notifiers: m.notifiers}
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
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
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
	for _, x := range d.Endpoints {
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

type bar struct {
	OK    bool
	Title string // empty for a slot with no check yet
}

type epView struct {
	ID, Name, Kind, Target, Status, Uptime, Avg, Last, Error, Spark string
	Paused, Alert                                                   bool
	Bars                                                            []bar
	Manage                                                          string // dashboard path when the viewer is an admin
}

type groupView struct {
	Name      string
	Endpoints []epView
	Down      int
}

type summary struct{ Up, Down, Unknown, Total int }

func (s summary) State() string {
	switch {
	case s.Down > 0:
		return "down"
	case s.Up == 0:
		return "unknown"
	}
	return "up"
}

const barCount = 60

// view renders groups (all when empty); details=false hides error text and targets (they can name internal hosts) from everyone but admins.
func (m *Monitor) view(groups []string, details bool) ([]groupView, summary) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(groups) == 0 {
		groups = m.groups()
	}
	var out []groupView
	var sum summary
	for _, g := range groups {
		gv := groupView{Name: g}
		for _, e := range m.eps {
			if e.Group != g {
				continue
			}
			v := epView{ID: e.ID, Name: e.Name, Kind: e.Kind(), Status: "unknown", Paused: e.Paused, Alert: e.Alert != nil}
			if details {
				v.Target = e.Target()
			}
			if n := len(e.Results); n > 0 {
				ok, total := 0, time.Duration(0)
				for _, r := range e.Results {
					if r.Success {
						ok++
					}
					total += r.Duration
				}
				last := e.Results[n-1]
				v.Status = map[bool]string{true: "up", false: "down"}[last.Success]
				v.Uptime = fmt.Sprintf("%.2f%%", 100*float64(ok)/float64(n))
				v.Avg = (total / time.Duration(n)).Round(time.Millisecond).String()
				v.Last = last.Time.UTC().Format("Jan 2 15:04 UTC")
				if details {
					v.Error = last.Error
				}
				recent := e.Results[max(0, n-barCount):]
				v.Bars = make([]bar, barCount-len(recent), barCount) // empty slots keep every row's bars aligned
				for _, r := range recent {
					t := r.Time.UTC().Format("Jan 2 15:04:05") + " · " + r.Duration.Round(time.Millisecond).String()
					if details && r.Error != "" {
						t += " · " + r.Error
					}
					v.Bars = append(v.Bars, bar{r.Success, t})
				}
				v.Spark = spark(recent)
			}
			if e.Paused {
				v.Status = "paused"
			}
			switch v.Status {
			case "up":
				sum.Up++
			case "down":
				sum.Down++
				gv.Down++
			default:
				sum.Unknown++
			}
			sum.Total++
			gv.Endpoints = append(gv.Endpoints, v)
		}
		out = append(out, gv)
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
