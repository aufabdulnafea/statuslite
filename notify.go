package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	ttemplate "text/template"
	"time"
)

// Notifier is one alert channel. Which of URL / Token / To are used depends on Type (see notifTypes).
type Notifier struct {
	ID        string    `yaml:"id"`
	Name      string    `yaml:"name"`
	Type      string    `yaml:"type"`
	URL       string    `yaml:"url"`
	Token     string    `yaml:"token"`
	To        string    `yaml:"to"`
	From      string    `yaml:"from"` // sender, for types that need one (Twilio, Signal)
	Disabled  bool      `yaml:"disabled"`
	Default   bool      `yaml:"default"`  // ticked for new monitors
	Template  string    `yaml:"template"` // webhook only: request body as a Go text/template over Event; empty = the built-in JSON
	LastSent  time.Time `yaml:"-"`        // last alert or test; zero when never used
	LastError string    `yaml:"-"`        // why LastSent failed; empty when it was delivered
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
	{"webhook", "Webhook (JSON)", `URL: receives POST {"group","name","status","error","message"}, or the body template below. Token: sent as Bearer, optional.`},
	{"teams", "Microsoft Teams", "URL: Workflows webhook URL (Teams channel → Workflows → \"Post to a channel when a webhook request is received\")."},
	{"googlechat", "Google Chat", "URL: space webhook URL (Space → Apps & integrations → Webhooks)."},
	{"matrix", "Matrix", "URL: homeserver like https://matrix.org. Token: the bot user's access token. Recipient: room ID like !abc:matrix.org (the bot must be in it)."},
	{"pagerduty", "PagerDuty", "Token: integration (routing) key of an Events API v2 integration. Down triggers an incident, recovery resolves it."},
	{"opsgenie", "Opsgenie", "Token: API key of an API integration. URL: https://api.eu.opsgenie.com for EU accounts; empty = US. Recovery closes the alert."},
	{"zulip", "Zulip", "URL: your Zulip site. Sender: the bot's email. Token: the bot's API key. Recipient: stream, or stream/topic."},
	{"rocketchat", "Rocket.Chat", "URL: incoming webhook URL."},
	{"pushbullet", "Pushbullet", "Token: access token (Settings → Account)."},
	{"homeassistant", "Home Assistant", "URL: like http://homeassistant.local:8123. Token: long-lived access token. Recipient: notify service, like mobile_app_my_phone."},
	{"signal", "Signal", "URL: a signal-cli-rest-api server. Sender: its registered number, like +4915112345678. Recipient: numbers or group IDs, comma separated."},
	{"twilio", "Twilio SMS", "Token: Account SID and auth token as SID:TOKEN. Sender: your Twilio number. Recipient: phone number, like +14155550100."},
	{"apprise", "Apprise", "URL: an Apprise API notify URL, like http://apprise:8000/notify/alerts (a stored config), or …/notify with Recipient set to Apprise URLs (comma separated). Reaches 100+ services."},
}

func (n *Notifier) validate() error {
	n.Name = strings.TrimSpace(n.Name)
	n.URL, n.Token, n.To = strings.TrimSpace(n.URL), strings.TrimSpace(n.Token), strings.TrimSpace(n.To)
	if n.Name == "" {
		return fmt.Errorf("name is required")
	}
	var need string // which fields this type requires
	switch n.Type {
	case "ntfy", "discord", "slack", "webhook", "teams", "googlechat", "rocketchat", "apprise":
		need = "u"
	case "gotify":
		need = "ut"
	case "telegram", "pushover":
		need = "tr"
	case "pagerduty", "pushbullet":
		need = "t"
	case "opsgenie":
		need = "t"
		if n.URL != "" {
			need = "ut"
		}
	case "matrix", "homeassistant":
		need = "utr"
	case "zulip":
		need = "utrf"
	case "signal":
		need = "urf"
	case "twilio":
		need = "trf"
		if sid, tok, ok := strings.Cut(n.Token, ":"); !ok || !strings.HasPrefix(sid, "AC") || tok == "" {
			return fmt.Errorf("token must be ACCOUNT_SID:AUTH_TOKEN")
		}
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
	if n.From = strings.TrimSpace(n.From); strings.Contains(need, "f") && n.From == "" {
		return fmt.Errorf("sender is required for %s", n.Type)
	}
	if n.Template = strings.TrimSpace(n.Template); n.Template != "" {
		if n.Type != "webhook" {
			n.Template = "" // only webhooks take a body template; the form keeps the field for every type
		} else if _, err := render(n.Template, Event{Group: "g", Name: "n", Down: true, Error: "e"}); err != nil {
			return fmt.Errorf("body template: %v", err)
		}
	}
	return nil
}

var tmplFuncs = ttemplate.FuncMap{
	"json": func(v any) (string, error) { b, err := json.Marshal(v); return string(b), err },
	"now":  func() string { return time.Now().UTC().Format(time.RFC3339) },
}

// render runs a webhook body template over ev.
func render(tmpl string, ev Event) ([]byte, error) {
	t, err := ttemplate.New("").Funcs(tmplFuncs).Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, ev); err != nil {
		return nil, err
	}
	if b.Len() > 64<<10 {
		return nil, errors.New("rendered body is over 64 KiB")
	}
	return b.Bytes(), nil
}

// Status is "down", "up" or "test", for webhooks.
func (e Event) Status() string {
	switch {
	case e.Test:
		return "test"
	case e.Down:
		return "down"
	case e.Degraded:
		return "degraded"
	}
	return "up"
}

type Event struct {
	Group, Name, Error string
	Description        string // the monitor's alert description, added to DOWN alerts
	Note               string // replaces "is DOWN" / "recovered", e.g. "is still DOWN" or "was paused while down"
	Down, Test         bool
	Degraded           bool     // slow or expiring soon, but up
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
	case e.Degraded:
		return e.Group + "/" + e.Name + " is DEGRADED"
	}
	return e.Group + "/" + e.Name + " recovered"
}

func (e Event) Text() string {
	switch {
	case e.Test:
		return "✅ Test notification from Upbeat. This channel works."
	case e.Down && e.Description != "":
		return "🔴 " + e.Title() + ": " + e.Error + "\n" + e.Description
	case e.Down:
		return "🔴 " + e.Title() + ": " + e.Error
	case e.Degraded:
		return "🟠 " + e.Title() + ": " + e.Error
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
	base := strings.TrimRight(n.URL, "/")
	key := ev.Group + "/" + ev.Name // ties an incident's trigger and resolve together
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
		if n.Template == "" {
			postJSON(n.URL, map[string]string{"group": ev.Group, "name": ev.Name, "status": ev.Status(), "error": ev.Error, "message": ev.Text()})
			break
		}
		body, rerr := render(n.Template, ev)
		if rerr != nil {
			return fmt.Errorf("body template: %v", rerr)
		}
		post(n.URL, "application/json", body)
	case "teams":
		postJSON(n.URL, map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{"type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"body": []any{
					map[string]any{"type": "TextBlock", "text": ev.Title(), "weight": "Bolder", "size": "Medium", "wrap": true,
						"color": map[bool]string{true: "Attention", false: "Good"}[ev.Down]},
					map[string]any{"type": "TextBlock", "text": ev.Text(), "wrap": true},
				}}}}})
	case "googlechat", "rocketchat":
		postJSON(n.URL, map[string]string{"text": ev.Text()})
	case "matrix":
		txn := fmt.Sprintf("upbeat-%d", time.Now().UnixNano())
		b, _ := json.Marshal(map[string]string{"msgtype": "m.text", "body": ev.Text()})
		if req, err = http.NewRequest(http.MethodPut, base+"/_matrix/client/v3/rooms/"+url.PathEscape(n.To)+"/send/m.room.message/"+txn, bytes.NewReader(b)); err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+n.Token)
		}
	case "pagerduty":
		action, sev := "trigger", "critical"
		switch {
		case ev.Test:
			sev = "info"
		case ev.Degraded:
			sev = "warning"
		case !ev.Down:
			action = "resolve"
		}
		postJSON("https://events.pagerduty.com/v2/enqueue", map[string]any{"routing_key": n.Token, "event_action": action, "dedup_key": key,
			"payload": map[string]string{"summary": ev.Title(), "source": "upbeat", "severity": sev, "group": ev.Group, "custom_details": ev.Text()}})
	case "opsgenie":
		api := cmp(base, "https://api.opsgenie.com")
		if ev.Down || ev.Test {
			postJSON(api+"/v2/alerts", map[string]any{"message": ev.Title(), "alias": key, "description": ev.Text(), "source": "upbeat",
				"priority": map[bool]string{true: "P5", false: "P1"}[ev.Test]})
		} else {
			postJSON(api+"/v2/alerts/"+url.PathEscape(key)+"/close?identifierType=alias", map[string]string{"source": "upbeat", "note": ev.Text()})
		}
		if err == nil {
			req.Header.Set("Authorization", "GenieKey "+n.Token)
		}
	case "zulip":
		stream, topic, _ := strings.Cut(n.To, "/")
		postForm(base+"/api/v1/messages", url.Values{"type": {"stream"}, "to": {stream}, "topic": {cmp(topic, "Upbeat")}, "content": {ev.Text()}})
		if err == nil {
			req.SetBasicAuth(n.From, n.Token)
		}
	case "pushbullet":
		postJSON("https://api.pushbullet.com/v2/pushes", map[string]string{"type": "note", "title": ev.Title(), "body": ev.Text()})
		if err == nil {
			req.Header.Set("Access-Token", n.Token)
		}
	case "homeassistant":
		postJSON(base+"/api/services/notify/"+url.PathEscape(n.To), map[string]string{"title": ev.Title(), "message": ev.Text()})
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+n.Token)
		}
	case "signal":
		var to []string
		for _, r := range strings.Split(n.To, ",") {
			if r = strings.TrimSpace(r); r != "" {
				to = append(to, r)
			}
		}
		postJSON(base+"/v2/send", map[string]any{"message": ev.Text(), "number": n.From, "recipients": to})
	case "twilio":
		sid, tok, _ := strings.Cut(n.Token, ":")
		postForm("https://api.twilio.com/2010-04-01/Accounts/"+url.PathEscape(sid)+"/Messages.json", url.Values{"To": {n.To}, "From": {n.From}, "Body": {ev.Text()}})
		if err == nil {
			req.SetBasicAuth(sid, tok)
		}
	case "apprise":
		typ := map[bool]string{true: "failure", false: "success"}[ev.Down]
		if ev.Test {
			typ = "info"
		} else if ev.Degraded {
			typ = "warning"
		}
		body := map[string]string{"title": ev.Title(), "body": ev.Text(), "type": typ}
		if n.To != "" {
			body["urls"] = n.To
		}
		postJSON(n.URL, body)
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
