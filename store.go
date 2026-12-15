package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure Go: the binary stays static
)

// history keeps every check result for a while, hourly totals for a year and status changes, in SQLite next to
// the data file. A nil *history does nothing, so tests and data-file-less runs need no database.
type history struct {
	db      *sql.DB
	ch      chan histItem
	done    chan struct{}
	keepRaw time.Duration
	drops   int // results lost because the writer fell behind
	mu      sync.Mutex
}

type histItem struct {
	id     string
	r      Result
	status string // set for a status change
	msg    string
}

const keepHourly = 400 * 24 * time.Hour

func openHistory(path string, keepRaw time.Duration) (*history, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(off)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS results(id TEXT NOT NULL, t INTEGER NOT NULL, ok INTEGER NOT NULL, warn INTEGER NOT NULL, dur_us INTEGER NOT NULL, err TEXT NOT NULL DEFAULT '')`,
		`CREATE INDEX IF NOT EXISTS results_id_t ON results(id, t)`,
		`CREATE TABLE IF NOT EXISTS hourly(id TEXT NOT NULL, h INTEGER NOT NULL, n INTEGER NOT NULL, ok INTEGER NOT NULL, warn INTEGER NOT NULL, sum_us INTEGER NOT NULL, max_us INTEGER NOT NULL, PRIMARY KEY(id, h)) WITHOUT ROWID`,
		`CREATE TABLE IF NOT EXISTS events(id TEXT NOT NULL, t INTEGER NOT NULL, status TEXT NOT NULL, msg TEXT NOT NULL DEFAULT '')`,
		`CREATE INDEX IF NOT EXISTS events_id_t ON events(id, t)`,
		`CREATE INDEX IF NOT EXISTS events_t ON events(t)`,
	} {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, fmt.Errorf("history %s: %w", path, err)
		}
	}
	h := &history{db: db, ch: make(chan histItem, 20000), done: make(chan struct{}), keepRaw: keepRaw}
	go h.writer()
	return h, nil
}

func (h *history) result(id string, r Result) { h.put(histItem{id: id, r: r}) }

func (h *history) event(id string, t time.Time, status, msg string) {
	h.put(histItem{id: id, r: Result{Time: t}, status: status, msg: trunc(msg, 500)})
}

// put queues an item without blocking the caller (record holds the monitor lock).
func (h *history) put(it histItem) {
	if h == nil {
		return
	}
	select {
	case h.ch <- it:
	default:
		h.mu.Lock()
		if h.drops++; h.drops%1000 == 1 {
			log.Printf("history: writer is behind, %d results dropped", h.drops)
		}
		h.mu.Unlock()
	}
}

// writer stores queued items in batches, one transaction every second or 2000 items, and prunes old rows daily.
func (h *history) writer() {
	defer close(h.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var batch []histItem
	lastPrune := time.Time{}
	flush := func() {
		if len(batch) > 0 {
			if err := h.write(batch); err != nil {
				log.Printf("history: %v", err)
			}
			batch = batch[:0]
		}
		if time.Since(lastPrune) > 24*time.Hour {
			lastPrune = time.Now()
			h.prune(lastPrune)
		}
	}
	for {
		select {
		case it, ok := <-h.ch:
			if !ok {
				flush()
				return
			}
			if batch = append(batch, it); len(batch) >= 2000 {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

func (h *history) write(batch []histItem) error {
	tx, err := h.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, _ := tx.Prepare(`INSERT INTO results(id, t, ok, warn, dur_us, err) VALUES(?, ?, ?, ?, ?, ?)`)
	hour, _ := tx.Prepare(`INSERT INTO hourly(id, h, n, ok, warn, sum_us, max_us) VALUES(?, ?, 1, ?, ?, ?, ?)
		ON CONFLICT(id, h) DO UPDATE SET n = n + 1, ok = ok + excluded.ok, warn = warn + excluded.warn, sum_us = sum_us + excluded.sum_us, max_us = max(max_us, excluded.max_us)`)
	ev, _ := tx.Prepare(`INSERT INTO events(id, t, status, msg) VALUES(?, ?, ?, ?)`)
	b := func(v bool) int { return map[bool]int{true: 1}[v] }
	for _, it := range batch {
		r := it.r
		if it.status != "" {
			if _, err := ev.Exec(it.id, r.Time.UnixMilli(), it.status, it.msg); err != nil {
				return err
			}
			continue
		}
		us := r.Duration.Microseconds()
		if _, err := res.Exec(it.id, r.Time.UnixMilli(), b(r.Success), b(r.Warn != ""), us, cmp(r.Error, r.Warn)); err != nil {
			return err
		}
		if _, err := hour.Exec(it.id, r.Time.Unix()/3600, b(r.Success), b(r.Warn != ""), us, us); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (h *history) prune(now time.Time) {
	for q, before := range map[string]int64{
		`DELETE FROM results WHERE t < ?`: now.Add(-h.keepRaw).UnixMilli(),
		`DELETE FROM hourly WHERE h < ?`:  now.Add(-keepHourly).Unix() / 3600,
		`DELETE FROM events WHERE t < ?`:  now.Add(-keepHourly).UnixMilli(),
	} {
		if _, err := h.db.Exec(q, before); err != nil {
			log.Printf("history prune: %v", err)
		}
	}
}

// close writes what is queued and closes the database.
func (h *history) close() {
	if h == nil {
		return
	}
	close(h.ch)
	<-h.done
	h.db.Close()
}

// forget deletes a removed monitor's history.
func (h *history) forget(id string) {
	if h == nil {
		return
	}
	go func() {
		for _, t := range []string{"results", "hourly", "events"} {
			if _, err := h.db.Exec(`DELETE FROM `+t+` WHERE id = ?`, id); err != nil {
				log.Printf("history: %v", err)
			}
		}
	}()
}

// raw returns the results of id since from, oldest first, at most limit.
func (h *history) raw(id string, from time.Time, limit int) []Result {
	if h == nil {
		return nil
	}
	rows, err := h.db.QueryContext(context.Background(),
		`SELECT t, ok, warn, dur_us, err FROM (SELECT * FROM results WHERE id = ? AND t >= ? ORDER BY t DESC LIMIT ?) ORDER BY t`, id, from.UnixMilli(), limit)
	if err != nil {
		log.Printf("history: %v", err)
		return nil
	}
	defer rows.Close()
	var out []Result
	for rows.Next() {
		var t, us int64
		var ok, warn bool
		var msg string
		if rows.Scan(&t, &ok, &warn, &us, &msg) == nil {
			r := Result{Time: time.UnixMilli(t), Success: ok, Duration: time.Duration(us) * time.Microsecond}
			if warn && ok {
				r.Warn = msg
			} else if !ok {
				r.Error = msg
			}
			out = append(out, r)
		}
	}
	return out
}

// bucket is a period's totals.
type bucket struct {
	Start        time.Time
	N, OK, Warn  int
	Avg, Max     time.Duration
	sumUs, maxUs int64
}

// buckets totals the hourly rows of id from from to now in buckets of size (a multiple of an hour).
func (h *history) buckets(id string, from time.Time, size time.Duration) []bucket {
	if h == nil {
		return nil
	}
	hours := int64(size / time.Hour)
	rows, err := h.db.Query(`SELECT h, n, ok, warn, sum_us, max_us FROM hourly WHERE id = ? AND h >= ? ORDER BY h`, id, from.Unix()/3600)
	if err != nil {
		log.Printf("history: %v", err)
		return nil
	}
	defer rows.Close()
	var out []bucket
	for rows.Next() {
		var hr, sum, mx int64
		var n, ok, warn int
		if rows.Scan(&hr, &n, &ok, &warn, &sum, &mx) != nil {
			continue
		}
		start := time.Unix((hr-(hr-from.Unix()/3600)%hours)*3600, 0)
		if len(out) == 0 || !out[len(out)-1].Start.Equal(start) {
			out = append(out, bucket{Start: start})
		}
		b := &out[len(out)-1]
		b.N, b.OK, b.Warn, b.sumUs, b.maxUs = b.N+n, b.OK+ok, b.Warn+warn, b.sumUs+sum, max(b.maxUs, mx)
	}
	for i := range out {
		if out[i].N > 0 {
			out[i].Avg = time.Duration(out[i].sumUs/int64(out[i].N)) * time.Microsecond
		}
		out[i].Max = time.Duration(out[i].maxUs) * time.Microsecond
	}
	return out
}

// uptime is the share of passing checks of id since from, or -1 without data.
func (h *history) uptime(id string, from time.Time) float64 {
	if h == nil {
		return -1
	}
	var n, ok sql.NullInt64
	h.db.QueryRow(`SELECT sum(n), sum(ok) FROM hourly WHERE id = ? AND h >= ?`, id, from.Unix()/3600).Scan(&n, &ok)
	if n.Int64 == 0 {
		return -1
	}
	return float64(ok.Int64) / float64(n.Int64)
}

// percentile returns the p-th percentile (0-1) response time of passing checks of id since from.
func (h *history) percentile(id string, from time.Time, p float64) time.Duration {
	if h == nil {
		return 0
	}
	var n int
	h.db.QueryRow(`SELECT count(*) FROM results WHERE id = ? AND t >= ? AND ok = 1`, id, from.UnixMilli()).Scan(&n)
	if n == 0 {
		return 0
	}
	var us int64
	h.db.QueryRow(`SELECT dur_us FROM results WHERE id = ? AND t >= ? AND ok = 1 ORDER BY dur_us LIMIT 1 OFFSET ?`,
		id, from.UnixMilli(), min(n-1, int(float64(n)*p))).Scan(&us)
	return time.Duration(us) * time.Microsecond
}

// change is one status change of a monitor.
type change struct {
	ID, Status, Msg string
	Time            time.Time
}

// changes returns the status changes of the given monitors (all when ids is nil) in [from, to), newest first.
func (h *history) changes(ids []string, from, to time.Time, limit int) []change {
	if h == nil || ids != nil && len(ids) == 0 {
		return nil
	}
	q, args := `SELECT id, t, status, msg FROM events WHERE t >= ? AND t < ?`, []any{from.UnixMilli(), to.UnixMilli()}
	if ids != nil {
		q += ` AND id IN (?` + strings.Repeat(`, ?`, len(ids)-1) + `)`
		for _, id := range ids {
			args = append(args, id)
		}
	}
	rows, err := h.db.Query(q+` ORDER BY t DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		log.Printf("history: %v", err)
		return nil
	}
	defer rows.Close()
	var out []change
	for rows.Next() {
		var c change
		var t int64
		if rows.Scan(&c.ID, &t, &c.Status, &c.Msg) == nil {
			c.Time = time.UnixMilli(t)
			out = append(out, c)
		}
	}
	return out
}

type outage struct {
	Key, Group, Name, Status string
	Time                     time.Time
}

// outages are the status changes since since of the monitors a dashboard shows, newest first, without error text.
func (m *Monitor) outages(d Dashboard, since time.Time) []outage {
	m.mu.Lock()
	byID := map[string]outage{}
	ids := []string{}
	for _, e := range m.eps {
		if d.shows(e) {
			byID[e.ID] = outage{Key: e.Key, Group: e.Group, Name: e.Name}
			ids = append(ids, e.ID)
		}
	}
	m.mu.Unlock() // no database work under the lock: it would hold up every check
	var out []outage
	for _, c := range m.hist.changes(ids, since, time.Now().Add(time.Minute), 100) {
		if o, ok := byID[c.ID]; ok {
			o.Status, o.Time = c.Status, c.Time
			out = append(out, o)
		}
	}
	return out
}

// shows reports whether the dashboard lists e.
func (d Dashboard) shows(e *Endpoint) bool {
	return (len(d.Groups) == 0 || slices.Contains(d.Groups, e.Group)) && (len(d.Tags) == 0 || slices.ContainsFunc(e.Tags, func(t string) bool { return slices.Contains(d.Tags, t) }))
}
