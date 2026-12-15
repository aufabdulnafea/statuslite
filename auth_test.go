package main

import (
	"bufio"
	"io"
	"mime/quotedprintable"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTOTPVector(t *testing.T) {
	// RFC 6238 appendix B, SHA-1, T=59s; the 6-digit code is the last 6 of 94287082.
	if c := totpCode(b32.EncodeToString([]byte("12345678901234567890")), 59/30); c != "287082" {
		t.Fatal(c)
	}
	s := newTOTPSecret()
	if totpMatch(s, totpCode(s, time.Now().Unix()/30)) == 0 || totpMatch(s, "000000x") != 0 || totpMatch("", "123456") != 0 {
		t.Fatal("match")
	}
}

func TestTwoFactorLogin(t *testing.T) {
	m, h, _ := testServer(t)
	me := loginAs(t, h, "admin", "hunter22")
	if w := do(h, "GET", "/account?2fa", "", me); !strings.Contains(w.Body.String(), "data:image/png;base64,") {
		t.Fatal("no QR code", w.Body.String())
	}
	secret := newTOTPSecret()
	now := time.Now().Unix() / 30
	if w := do(h, "POST", "/account", "action=2fa-on&secret="+secret+"&code=000000", me); w.Code != 400 || m.users[0].TOTP != "" {
		t.Fatal("wrong code turned 2FA on", w.Code)
	}
	w := do(h, "POST", "/account", "action=2fa-on&secret="+secret+"&code="+totpCode(secret, now), me)
	codes := regexp.MustCompile(`<span>([a-z2-9]{4}-[a-z2-9]{4})</span>`).FindAllStringSubmatch(w.Body.String(), -1)
	if w.Code != 200 || m.users[0].TOTP != secret || len(codes) != 8 {
		t.Fatal("enable 2FA shows recovery codes", w.Code, codes)
	}
	// Password alone now leads to the code step, not a session.
	w = do(h, "POST", "/login", "username=admin&password=hunter22", nil)
	if w.Code != 200 || len(w.Result().Cookies()) != 0 {
		t.Fatal("password alone logged in", w.Code)
	}
	tok := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(w.Body.String())[1]
	if w := do(h, "GET", "/d/ops", "", map[string]string{"Cookie": "session=" + tok}); w.Code != 303 {
		t.Fatal("2FA token works as a session cookie", w.Code)
	}
	login := func(code string) int {
		return do(h, "POST", "/login", url.Values{"token": {tok}, "code": {code}}.Encode(), nil).Code
	}
	if c := login(totpCode(secret, now)); c != 401 {
		t.Fatal("the code used to enable 2FA was accepted again", c)
	}
	if c := login(totpCode(secret, now+1)); c != 303 {
		t.Fatal("valid code refused", c)
	}
	if c := login(codes[0][1]); c != 303 {
		t.Fatal("recovery code refused", c)
	}
	if c := login(codes[0][1]); c != 401 {
		t.Fatal("recovery code worked twice", c)
	}
	// Admin can reset 2FA for another user; turning your own off needs a code.
	if w := do(h, "POST", "/account", "action=2fa-off&code=000000", me); w.Code != 400 || m.users[0].TOTP == "" {
		t.Fatal("2FA turned off without a valid code", w.Code)
	}
	m.users = append(m.users, User{Name: "bob", PasswordHash: m.users[0].PasswordHash, TOTP: secret})
	if w := do(h, "POST", "/admin/users", "action=2fa-off&name=bob", me); w.Code != 303 || m.users[1].TOTP != "" {
		t.Fatal("admin reset 2FA", w.Code)
	}
}

// fakeSMTP accepts mail without TLS or auth and sends each message's DATA on the channel.
func fakeSMTP(t *testing.T) (int, chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				io.WriteString(c, "220 fake\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "DATA"):
						io.WriteString(c, "354 go\r\n")
						var b strings.Builder
						for l, _ := r.ReadString('\n'); l != ".\r\n" && l != ""; l, _ = r.ReadString('\n') {
							b.WriteString(l)
						}
						got <- b.String()
						io.WriteString(c, "250 ok\r\n")
					case strings.HasPrefix(cmd, "QUIT"):
						io.WriteString(c, "221 bye\r\n")
						return
					default:
						io.WriteString(c, "250 ok\r\n")
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func recv(t *testing.T, got chan string) string {
	t.Helper()
	select {
	case msg := <-got:
		b, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(msg)))
		return string(b)
	case <-time.After(5 * time.Second):
		t.Fatal("no email sent")
	}
	return ""
}

func TestPasswordResetByEmail(t *testing.T) {
	m, h, _ := testServer(t)
	port, got := fakeSMTP(t)
	me := loginAs(t, h, "admin", "hunter22")
	if w := do(h, "GET", "/forgot", "", nil); w.Code != 404 {
		t.Fatal("reset offered without email set up", w.Code)
	}
	form := url.Values{"title": {"Acme Status"}, "url": {"https://status.acme.test/"}, "smtp_host": {"localhost"},
		"smtp_port": {strconv.Itoa(port)}, "smtp_from": {"Acme <alerts@acme.test>"},
		"action": {"testmail"}, "test_to": {"ops@acme.test"}}
	if w := do(h, "POST", "/admin/settings", form.Encode(), me); w.Code != 303 || m.settings.URL != "https://status.acme.test" {
		t.Fatal("save SMTP", w.Code, w.Body.String())
	}
	if msg := recv(t, got); !strings.Contains(msg, "Email is working") || !strings.Contains(msg, "https://status.acme.test/admin/settings") {
		t.Fatal("test email", msg)
	}
	if w := do(h, "POST", "/account", "action=email&email=Admin+<admin@acme.test>&current=hunter22", me); w.Code != 303 || m.users[0].Email != "admin@acme.test" {
		t.Fatal("set email", w.Code, w.Body.String())
	}
	// Unknown accounts get the same answer and no email.
	if w := do(h, "POST", "/forgot", "who=nobody", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "on its way") {
		t.Fatal(w.Code)
	}
	do(h, "POST", "/forgot", "who=ADMIN@acme.test", map[string]string{"Host": "evil.test"})
	msg := recv(t, got)
	if strings.Contains(msg, "evil.test") {
		t.Fatal("reset link used the request's Host")
	}
	link := regexp.MustCompile(`https://status\.acme\.test(/reset\?t=[^"\s<]+)`).FindStringSubmatch(msg)
	if link == nil {
		t.Fatal("no reset link", msg)
	}
	path := strings.ReplaceAll(link[1], "&amp;", "&")
	if w := do(h, "GET", path, "", nil); w.Code != 200 {
		t.Fatal("open reset link", w.Code)
	}
	tok, _ := url.ParseQuery(strings.SplitN(path, "?", 2)[1])
	body := url.Values{"t": {tok.Get("t")}, "new": {"brandnew1"}, "new2": {"brandnew1"}}.Encode()
	if w := do(h, "POST", "/reset", body, nil); w.Code != 303 {
		t.Fatal("reset", w.Code, w.Body.String())
	}
	if msg := recv(t, got); !strings.Contains(msg, "Your password was changed") {
		t.Fatal("no notice", msg)
	}
	if w := do(h, "POST", "/reset", body, nil); w.Code != 400 {
		t.Fatal("reset link worked twice", w.Code)
	}
	loginAs(t, h, "admin", "brandnew1")
}

func TestEmailChannel(t *testing.T) {
	m, h, _ := testServer(t)
	port, got := fakeSMTP(t)
	m.settings.SMTP = SMTP{Host: "127.0.0.1", Port: port, From: "alerts@acme.test"}
	me := loginAs(t, h, "admin", "hunter22")
	if w := do(h, "POST", "/admin/notifications", "type=email&name=Ops&to=not-an-address", me); w.Code != 400 {
		t.Fatal("bad recipient accepted", w.Code)
	}
	if w := do(h, "POST", "/admin/notifications", "type=email&name=Ops&to=ops@acme.test", me); w.Code != 303 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := m.sendTo(m.notifiers[0], Event{Group: "web", Name: "site", Error: "HTTP 503 <script>", Down: true}); err != nil {
		t.Fatal(err)
	}
	msg := recv(t, got)
	for _, want := range []string{"Subject: =?utf-8?q?", "site is down", "HTTP 503 &lt;script&gt;", "text/plain", "text/html"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("email lacks %q:\n%s", want, msg)
		}
	}
}

func TestLoginByEmail(t *testing.T) {
	m, h, _ := testServer(t)
	me := loginAs(t, h, "admin", "hunter22")
	if w := do(h, "POST", "/account", "action=email&email=boss@example.com&current=hunter22", me); w.Code != 303 {
		t.Fatal("set email", w.Code)
	}
	w := do(h, "POST", "/login", "username=BOSS@example.com&password=hunter22", nil)
	if w.Code != 303 || len(w.Result().Cookies()) == 0 {
		t.Fatal("email login failed", w.Code)
	}
	if w := do(h, "POST", "/login", "username=boss@example.com&password=wrong", nil); w.Code != 401 {
		t.Fatal("wrong password by email", w.Code)
	}
	if w := do(h, "POST", "/admin/users", "action=add&name=eve&password=password1&email=Boss@Example.com", me); len(m.users) != 1 {
		t.Fatal("duplicate email accepted", w.Code)
	}
	if w := do(h, "POST", "/admin/users", "action=add&name=eve&password=password1&email=eve@example.com", me); len(m.users) != 2 {
		t.Fatal("add user", w.Code)
	}
}
