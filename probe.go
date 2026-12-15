package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Remote probes check monitors from other places. A probe is this binary run with -probe: it fetches the monitors
// of its region with a probe token, checks them on their intervals, and sends the results back. The server judges
// a monitor with regions from the latest result of each: down when Quorum regions fail.

type probeMonitor struct {
	ID  string
	Cfg EndpointCfg
}

type probeResult struct {
	ID string `json:"id"`
	Result
}

// combine judges a monitor checked from several regions. local is this server's own result, when it checks it too.
func (m *Monitor) combine(e *Endpoint, cfg *EndpointCfg, local Result, now time.Time) Result {
	fresh := 2*cfg.Interval + cfg.Timeout + 15*time.Second
	var failed []string
	firstErr, firstWarn := "", ""
	ok, total := 0, time.Duration(0)
	m.mu.Lock()
	for _, reg := range cfg.Regions {
		r, have := e.regional[reg]
		if reg == "local" {
			r, have = local, true
		}
		switch {
		case !have || now.Sub(r.Time) > fresh:
			failed = append(failed, reg)
			firstErr = cmp(firstErr, "no recent result from "+reg)
		case !r.Success:
			failed = append(failed, reg)
			firstErr = cmp(firstErr, reg+": "+r.Error)
		default:
			ok++
			total += r.Duration
			firstWarn = cmp(firstWarn, r.Warn)
		}
	}
	m.mu.Unlock()
	res := Result{Time: now, Cert: local.Cert, Domain: local.Domain}
	if len(failed) >= max(cfg.Quorum, 1) {
		res.Error = fmt.Sprintf("down from %s: %s", strings.Join(failed, ", "), firstErr)
		return res
	}
	res.Success, res.Warn = true, firstWarn
	if ok > 0 {
		res.Duration = total / time.Duration(ok)
	}
	return res
}

// probeAuth checks a probe token and returns its region.
func (s *server) probeAuth(w http.ResponseWriter, r *http.Request) (string, bool) {
	t := s.apiToken(r)
	if t == nil || t.Scope != "probe" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "a probe token is required", http.StatusUnauthorized)
		return "", false
	}
	return t.Region, true
}

// probeMonitors serves a probe the monitors of its region, with everything needed to check them.
func (s *server) probeMonitors(w http.ResponseWriter, r *http.Request) {
	region, ok := s.probeAuth(w, r)
	if !ok {
		return
	}
	out := struct {
		BlockPrivate bool
		Monitors     []probeMonitor
	}{Monitors: []probeMonitor{}}
	s.m.mu.Lock()
	out.BlockPrivate = s.m.settings.BlockPrivate
	for _, e := range s.m.eps {
		if !e.Paused && slices.Contains(e.Regions, region) && e.Kind() != "push" && e.Kind() != "group" {
			out.Monitors = append(out.Monitors, probeMonitor{e.ID, e.EndpointCfg})
		}
	}
	s.m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// probeResults takes a probe's results.
func (s *server) probeResults(w http.ResponseWriter, r *http.Request) {
	region, ok := s.probeAuth(w, r)
	if !ok {
		return
	}
	var rs []probeResult
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&rs); err != nil {
		http.Error(w, "bad results: "+err.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now()
	s.m.mu.Lock()
	for _, x := range rs {
		e := s.m.find(x.ID)
		if e == nil || !slices.Contains(e.Regions, region) {
			continue
		}
		if x.Time.After(now) || now.Sub(x.Time) > time.Hour { // the probe's clock is off: trust ours
			x.Time = now
		}
		x.Error, x.Warn = trunc(x.Error, 500), trunc(x.Warn, 500)
		if e.regional == nil {
			e.regional = map[string]Result{}
		}
		if old, have := e.regional[region]; !have || x.Time.After(old.Time) {
			e.regional[region] = x.Result
		}
	}
	s.m.mu.Unlock()
	w.Write([]byte("ok"))
}

// runProbe is the -probe mode: check the region's monitors and report to server until ctx ends.
func runProbe(ctx context.Context, server, token string) error {
	server = strings.TrimRight(server, "/")
	c := &http.Client{Timeout: 30 * time.Second}
	call := func(method, path string, body any, out any) error {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, server+path, rd)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
			return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		if out != nil {
			return json.NewDecoder(resp.Body).Decode(out)
		}
		return nil
	}
	var (
		mu      sync.Mutex
		mons    = map[string]*probeState{}
		pending []probeResult
	)
	refresh := func() error {
		var v struct {
			BlockPrivate bool
			Monitors     []probeMonitor
		}
		if err := call("GET", "/api/v1/probe/monitors", nil, &v); err != nil {
			return err
		}
		blockPrivate.Store(v.BlockPrivate)
		mu.Lock()
		seen := map[string]bool{}
		for _, pm := range v.Monitors {
			seen[pm.ID] = true
			if st := mons[pm.ID]; st != nil {
				st.cfg = pm.Cfg
			} else {
				mons[pm.ID] = &probeState{cfg: pm.Cfg}
			}
		}
		for id := range mons {
			if !seen[id] {
				delete(mons, id)
			}
		}
		log.Printf("probe: %d monitors", len(mons))
		mu.Unlock()
		return nil
	}
	if err := refresh(); err != nil {
		return err
	}
	client := &http.Client{Transport: transport(false)}
	sem := make(chan struct{}, 32)
	go every(ctx, time.Minute, func() {
		if err := refresh(); err != nil && ctx.Err() == nil {
			log.Printf("probe: %v", err)
		}
	})
	go every(ctx, 5*time.Second, func() {
		mu.Lock()
		batch := pending
		pending = nil
		mu.Unlock()
		if len(batch) == 0 {
			return
		}
		if err := call("POST", "/api/v1/probe/results", batch, nil); err != nil && ctx.Err() == nil {
			log.Printf("probe: sending %d results: %v", len(batch), err)
			mu.Lock()
			if len(pending) < 10000 { // keep them for the next try
				pending = append(batch, pending...)
			}
			mu.Unlock()
		}
	})
	every(ctx, time.Second, func() {
		now := time.Now()
		mu.Lock()
		for id, st := range mons {
			if st.running || now.Before(st.next) {
				continue
			}
			st.running, st.next = true, now.Add(st.cfg.Interval)
			cfg := st.cfg
			go func() {
				sem <- struct{}{}
				r := check(client, &cfg)
				<-sem
				mu.Lock()
				st.running = false
				pending = append(pending, probeResult{id, r})
				mu.Unlock()
			}()
		}
		mu.Unlock()
	})
	return errors.New("stopped")
}

type probeState struct {
	cfg     EndpointCfg
	next    time.Time
	running bool
}
