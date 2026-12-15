package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Notifier is one alert channel. Which of URL / Token / To are used depends on Type (see notifTypes).
type Notifier struct {
	ID, Name, Type, URL, Token, To string
	Disabled                       bool
	LastSent                       time.Time // last alert or test; zero when never used
	LastError                      string    // why LastSent failed; empty when it was delivered
}

type notifType struct{ Type, Label, Help string }

var notifTypes = []notifType{
	{"ntfy", "ntfy", "URL: topic URL like https://ntfy.sh/my-alerts. Token: access token, only for protected topics."},
	{"telegram", "Telegram", "Token: bot token from @BotFather. Recipient: chat ID."},
	{"discord", "Discord", "URL: channel webhook URL (Channel settings → Integrations → Webhooks)."},
	{"slack", "Slack / Mattermost", "URL: incoming webhook URL."},
	{"gotify", "Gotify", "URL: server URL like https://gotify.example.com. Token: application token."},
	{"pushover", "Pushover", "Token: application API token. Recipient: user or group key."},
	{"email", "Email", "Recipient: email address. Sent through the mail server set under Settings."},
	{"webhook", "Webhook (JSON)", `URL: receives POST {"group","name","status","error","message"}. Token: sent as Bearer, optional.`},
}

func (n *Notifier) validate() error {
	n.Name = strings.TrimSpace(n.Name)
	n.URL, n.Token, n.To = strings.TrimSpace(n.URL), strings.TrimSpace(n.Token), strings.TrimSpace(n.To)
	if n.Name == "" {
		return fmt.Errorf("name is required")
	}
	var need string // which fields this type requires
	switch n.Type {
	case "ntfy", "discord", "slack", "webhook":
		need = "u"
	case "gotify":
		need = "ut"
	case "telegram", "pushover":
		need = "tr"
	case "email":
		need = "r"
		if _, err := parseEmail(n.To); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown channel type %q", n.Type)
	}
	if strings.Contains(need, "u") {
		if u, err := url.Parse(n.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("URL must start with http:// or https://")
		}
	}
	if strings.Contains(need, "t") && n.Token == "" {
		return fmt.Errorf("token is required for %s", n.Type)
	}
	if strings.Contains(need, "r") && n.To == "" {
		return fmt.Errorf("recipient is required for %s", n.Type)
	}
	return nil
}

type Event struct {
	Group, Name, Error string
	Note               string // replaces "is DOWN" / "recovered", e.g. "is still DOWN" or "was paused while down"
	Down, Test         bool
	Channels           []string // notifier IDs; empty = all
}

func (e Event) Title() string {
	switch {
	case e.Test:
		return "Upbeat test"
	case e.Note != "":
		return e.Group + "/" + e.Name + " " + e.Note
	case e.Down:
		return e.Group + "/" + e.Name + " is DOWN"
	}
	return e.Group + "/" + e.Name + " recovered"
}

func (e Event) Text() string {
	switch {
	case e.Test:
		return "✅ Test notification from Upbeat. This channel works."
	case e.Down:
		return "🔴 " + e.Title() + ": " + e.Error
	}
	return "🟢 " + e.Title()
}

var notifyClient = &http.Client{Timeout: 10 * time.Second, Transport: transport(false)}

func send(n Notifier, ev Event) error {
	var req *http.Request
	var err error
	post := func(u, ctype string, body []byte) {
		if req, err = http.NewRequest(http.MethodPost, u, bytes.NewReader(body)); err == nil {
			req.Header.Set("Content-Type", ctype)
		}
	}
	postJSON := func(u string, v any) { b, _ := json.Marshal(v); post(u, "application/json", b) }
	postForm := func(u string, v url.Values) { post(u, "application/x-www-form-urlencoded", []byte(v.Encode())) }
	prio := map[bool]string{true: "high", false: "default"}[ev.Down]

	switch n.Type {
	case "ntfy":
		post(n.URL, "text/plain", []byte(ev.Text()))
		if err == nil {
			req.Header.Set("Title", ev.Title())
			req.Header.Set("Priority", prio)
			req.Header.Set("Tags", map[bool]string{true: "rotating_light", false: "white_check_mark"}[ev.Down])
		}
	case "telegram":
		postForm("https://api.telegram.org/bot"+n.Token+"/sendMessage", url.Values{"chat_id": {n.To}, "text": {ev.Text()}})
	case "discord":
		postJSON(n.URL, map[string]string{"content": ev.Text()})
	case "slack":
		postJSON(n.URL, map[string]string{"text": ev.Text()})
	case "gotify":
		postJSON(strings.TrimRight(n.URL, "/")+"/message", map[string]any{"title": ev.Title(), "message": ev.Text(), "priority": map[bool]int{true: 8, false: 4}[ev.Down]})
		if err == nil {
			req.Header.Set("X-Gotify-Key", n.Token)
		}
	case "pushover":
		postForm("https://api.pushover.net/1/messages.json", url.Values{"token": {n.Token}, "user": {n.To}, "title": {ev.Title()},
			"message": {ev.Text()}, "priority": {map[bool]string{true: "1", false: "0"}[ev.Down]}})
	case "webhook":
		status := map[bool]string{true: "down", false: "up"}[ev.Down]
		if ev.Test {
			status = "test"
		}
		postJSON(n.URL, map[string]string{"group": ev.Group, "name": ev.Name, "status": status, "error": ev.Error, "message": ev.Text()})
	default:
		return fmt.Errorf("unknown channel type %q", n.Type)
	}
	if err != nil {
		return err
	}
	if n.Token != "" && (n.Type == "ntfy" || n.Type == "webhook") {
		req.Header.Set("Authorization", "Bearer "+n.Token)
	}
	resp, err := notifyClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // url.Error would print the URL, which holds secrets (bot token, webhook key)
		}
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	return nil
}
