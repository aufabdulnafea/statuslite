package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Subscriber gets emails about a public dashboard's incidents, maintenance and outages, after confirming the address.
type Subscriber struct {
	ID, Email, Dashboard string
	Hash                 string // sha256 of the secret in the confirm link
	Confirmed            bool
	Created              time.Time
}

const maxSubscribers = 10000 // per dashboard

// subscribable is the dashboard with this slug if visitors may subscribe to it. mu must be held.
func (m *Monitor) subscribable(slug string) (Dashboard, bool) {
	i := slices.IndexFunc(m.dashboards, func(d Dashboard) bool { return d.Slug == slug })
	if i < 0 || !m.dashboards[i].Public || !m.dashboards[i].Subscribe {
		return Dashboard{}, false
	}
	return m.dashboards[i], true
}

// subscribe handles the form on a dashboard (POST) and the confirm link (GET ?s=&t=).
func (s *server) subscribe(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	s.m.mu.Lock()
	d, ok := s.m.subscribable(slug)
	s.m.mu.Unlock()
	if !ok || !s.m.mailReady() {
		http.NotFound(w, r)
		return
	}
	back := func(msg string) { http.Redirect(w, r, "/d/"+slug+"?sub="+url.QueryEscape(msg), http.StatusSeeOther) }
	if r.Method == http.MethodGet {
		id, tok := r.FormValue("s"), r.FormValue("t")
		err := s.m.edit(func() error {
			i := slices.IndexFunc(s.m.subscribers, func(x Subscriber) bool { return x.ID == id && x.Dashboard == slug })
			if i < 0 || subtle.ConstantTimeCompare([]byte(hashToken(tok)), []byte(s.m.subscribers[i].Hash)) != 1 {
				return errors.New("bad link")
			}
			s.m.subscribers[i].Confirmed = true
			return nil
		})
		if err != nil {
			back("That link is no longer valid. Subscribe again.")
			return
		}
		back("You're subscribed. You'll get an email when something happens.")
		return
	}
	ip := s.clientIP(r)
	if s.subLim.blocked(ip) {
		back("Too many attempts. Try again later.")
		return
	}
	s.subLim.fail(ip) // every attempt counts: 5 per IP every 15 minutes
	addr, err := parseEmail(r.FormValue("email"))
	if err != nil {
		back(err.Error())
		return
	}
	tok := newToken()
	sub := Subscriber{ID: newID(), Email: addr, Dashboard: slug, Hash: hashToken(tok), Created: time.Now()}
	fresh := false
	err = s.m.edit(func() error {
		n := 0
		for _, x := range s.m.subscribers {
			if x.Dashboard == slug {
				n++
			}
		}
		i := slices.IndexFunc(s.m.subscribers, func(x Subscriber) bool { return x.Dashboard == slug && strings.EqualFold(x.Email, addr) })
		switch {
		case i >= 0 && s.m.subscribers[i].Confirmed:
			return nil // already in: say the same as for a new address, so the form can't tell who subscribed
		case i >= 0:
			s.m.subscribers[i] = sub // a new link replaces the old one
		case n >= maxSubscribers:
			return errors.New("This page has too many subscribers.")
		default:
			s.m.subscribers = append(s.m.subscribers, sub)
		}
		fresh = true
		return nil
	})
	if err != nil {
		back(err.Error())
		return
	}
	if fresh {
		link := "/d/" + slug + "/subscribe?s=" + sub.ID + "&t=" + tok
		go func() {
			if err := s.m.mail(addr, email{Subject: "Confirm your subscription to " + d.Title, Preheader: "One click and you'll hear about incidents and maintenance.",
				Heading: "Confirm your subscription", Lines: []string{"Someone (hopefully you) asked to get emails about " + d.Title + ": incidents, planned maintenance and outages."},
				Button: "Confirm subscription", Link: link, Note: "Didn't ask for this? Ignore this email and nothing happens."}); err != nil {
				log.Printf("subscribe %s: %v", addr, err)
			}
		}()
	}
	back("Almost done: check your inbox and click the link to confirm.")
}

// unsubscribe removes a subscriber from the link in their emails (GET shows a page; POST is the one-click mail header).
func (s *server) unsubscribe(w http.ResponseWriter, r *http.Request) {
	id, tok := r.FormValue("s"), r.FormValue("t")
	found := false
	s.m.edit(func() error {
		i := slices.IndexFunc(s.m.subscribers, func(x Subscriber) bool { return x.ID == id })
		if i >= 0 && subtle.ConstantTimeCompare([]byte(tok), []byte(s.m.unsubToken(id))) == 1 {
			s.m.subscribers = slices.Delete(s.m.subscribers, i, i+1)
			found = true
		}
		return nil
	})
	if r.Method == http.MethodPost {
		w.Write([]byte("ok"))
		return
	}
	msg := "You won't get any more emails from this status page."
	if !found {
		msg = "This link was already used, or the subscription doesn't exist."
	}
	s.render(w, r, http.StatusOK, "error", page{Title: "Unsubscribed", Error: msg})
}

// unsubToken is the secret in a subscriber's unsubscribe links: the same in every email. mu must be held.
func (m *Monitor) unsubToken(id string) string {
	if m.settings.LinkKey == "" {
		m.settings.LinkKey = newToken()
	}
	mac := hmac.New(sha256.New, []byte(m.settings.LinkKey))
	mac.Write([]byte("unsubscribe|" + id))
	return hex.EncodeToString(mac.Sum(nil))
}

// audience lists the confirmed subscribers of public dashboards matching keep, and those dashboards' titles. mu must be held.
func (m *Monitor) audience(keep func(Dashboard) bool) (subs []Subscriber, titles map[string]string) {
	titles = map[string]string{}
	now := time.Now()
	m.subscribers = slices.DeleteFunc(m.subscribers, func(x Subscriber) bool { return !x.Confirmed && now.Sub(x.Created) > 48*time.Hour })
	for _, d := range m.dashboards {
		if d.Public && d.Subscribe && keep(d) {
			titles[d.Slug] = d.Title
		}
	}
	for _, x := range m.subscribers {
		if _, ok := titles[x.Dashboard]; ok && x.Confirmed {
			subs = append(subs, x)
		}
	}
	return subs, titles
}

// tellSubscribers emails the subscribers of every dashboard that shows notice n. what is "new", "updated" or "resolved".
func (m *Monitor) tellSubscribers(n Notice, what string) {
	if !m.mailReady() {
		return
	}
	m.mu.Lock()
	subs, titles := m.audience(func(d Dashboard) bool {
		return len(d.Groups) == 0 || len(n.Groups) == 0 || slices.ContainsFunc(d.Groups, n.covers)
	})
	m.mu.Unlock()
	kind := strings.ToUpper(n.Kind()[:1]) + n.Kind()[1:]
	e := email{Subject: kind + ": " + n.Title, Preheader: n.Body, Badge: kind, Heading: n.Title, Tone: map[bool]string{true: "", false: "fail"}[n.Maintenance || n.Announce],
		Lines: []string{n.Body}, Facts: [][2]string{{"When", noticeWhen(n, time.Now())}}}
	switch what {
	case "updated":
		if u := n.Updates; len(u) > 0 {
			last := u[len(u)-1]
			e.Subject = kind + " update (" + last.Status + "): " + n.Title
			e.Lines, e.Preheader = []string{last.Text}, last.Text
			e.Facts = append(e.Facts, [2]string{"Status", last.Status})
		}
	case "resolved":
		e.Subject, e.Tone = map[bool]string{true: "Maintenance ended: ", false: "Resolved: "}[n.Maintenance]+n.Title, "ok"
	}
	m.sendSubscribers(subs, titles, e)
}

// alertSubscribers emails public dashboards' subscribers when one of its monitors goes down or recovers (no error text).
func (m *Monitor) alertSubscribers(ev Event) {
	if ev.Test || ev.Degraded || ev.Note != "" && !ev.Down || !m.mailReady() {
		return
	}
	if ev.Note != "" { // "still DOWN" reminders are for the team, not the public
		return
	}
	m.mu.Lock()
	e := m.byKey[key(ev.Group, ev.Name)]
	subs, titles := m.audience(func(d Dashboard) bool { return e != nil && d.shows(e) })
	m.mu.Unlock()
	msg := email{Subject: "🟢 " + ev.Name + " is back up", Badge: "Recovered", Tone: "ok", Heading: ev.Name + " has recovered",
		Lines: []string{"It is working normally again."}, Facts: [][2]string{{"When", time.Now().UTC().Format("Mon 2 Jan 2006, 15:04 UTC")}}}
	if ev.Down {
		msg = email{Subject: "🔴 " + ev.Name + " is down", Badge: "Outage", Tone: "fail", Heading: ev.Name + " is down",
			Lines: []string{"We noticed a problem and are looking into it. You'll get another email when it recovers."}, Facts: msg.Facts}
	}
	m.sendSubscribers(subs, titles, msg)
}

// sendSubscribers mails e to subs, one after the other in the background, each with its own unsubscribe link.
func (m *Monitor) sendSubscribers(subs []Subscriber, titles map[string]string, e email) {
	if len(subs) == 0 {
		return
	}
	tokens := make([]string, len(subs))
	m.mu.Lock()
	for i, x := range subs {
		tokens[i] = m.unsubToken(x.ID)
	}
	site := m.settings.URL
	m.mu.Unlock()
	m.dirty.Store(true) // a new LinkKey must be saved
	go func() {
		for i, x := range subs {
			msg := e
			msg.Link, msg.Button = "/d/"+x.Dashboard, "View "+titles[x.Dashboard]
			msg.Unsubscribe = site + "/unsubscribe?s=" + x.ID + "&t=" + tokens[i]
			msg.Note = "You get this because you subscribed to " + titles[x.Dashboard] + ". Unsubscribe: " + msg.Unsubscribe
			if err := m.mail(x.Email, msg); err != nil {
				log.Printf("subscriber %s: %v", x.Email, err)
			}
			time.Sleep(200 * time.Millisecond) // go easy on the mail server
		}
	}()
}
