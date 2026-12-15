package main

import (
	"net/http"
	"sync"
	"time"
)

// hub tells open dashboards that a monitor changed status, so they reload at once instead of at the next refresh.
type hub struct {
	mu   sync.Mutex
	subs map[chan struct{}]struct{}
}

const maxLive = 500 // open live connections; more fall back to timed refresh

func (h *hub) subscribe() (chan struct{}, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= maxLive {
		return nil, false
	}
	if h.subs == nil {
		h.subs = map[chan struct{}]struct{}{}
	}
	ch := make(chan struct{}, 1)
	h.subs[ch] = struct{}{}
	return ch, true
}

func (h *hub) unsubscribe(ch chan struct{}) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

// changed wakes every subscriber without blocking (record calls it with mu held).
func (m *Monitor) changed() {
	m.hub.mu.Lock()
	for ch := range m.hub.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	m.hub.mu.Unlock()
}

// live streams "change" events to a dashboard (Server-Sent Events). The page reloads its data on each.
func (s *server) live(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.dashFor(w, r); !ok {
		return
	}
	ch, ok := s.m.hub.subscribe()
	if !ok {
		http.Error(w, "too many live connections", http.StatusServiceUnavailable)
		return
	}
	defer s.m.hub.unsubscribe(ch)
	rc := http.NewResponseController(w)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // nginx: don't buffer the stream
	send := func(msg string) bool {
		rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := w.Write([]byte(msg)); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send("retry: 10000\n: connected\n\n") {
		return
	}
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if !send(": ping\n\n") {
				return
			}
		case <-ch:
			// a burst of changes becomes one reload
			select {
			case <-r.Context().Done():
				return
			case <-time.After(2 * time.Second):
			}
			select {
			case <-ch:
			default:
			}
			if !send("event: change\ndata: 1\n\n") {
				return
			}
		}
	}
}
