package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/net/publicsuffix"
)

// blockedAddr refuses loopback, private, link-local and CGNAT addresses while Settings.BlockPrivate is on.
func blockedAddr(ip netip.Addr) error {
	if !blockPrivate.Load() {
		return nil
	}
	if ip = ip.Unmap(); ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return fmt.Errorf("%s is a private address (blocked under Settings)", ip)
	}
	return nil
}

// guard is a net.Dialer Control: with BlockPrivate on, it refuses private addresses.
// It sees the resolved address, so DNS tricks can't get around it.
func guard(_, address string, _ syscall.RawConn) error {
	if !blockPrivate.Load() {
		return nil
	}
	host, _, _ := net.SplitHostPort(address)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	return blockedAddr(ip)
}

// transport is http.DefaultTransport with guard on every connection.
func transport(insecure bool) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: guard}).DialContext
	if insecure {
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // the admin turned verification off for this monitor
	}
	return t
}

var insecureTransport = transport(true)

// resolver is the DNS resolver for e: its own server, or the system's.
func resolver(e *EndpointCfg) *net.Resolver {
	if e.Resolver == "" {
		return net.DefaultResolver
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Control: guard}).DialContext(ctx, network, e.Resolver)
	}}
}

// netw is "tcp", "tcp4" or "tcp6" (or udp…) as e.IPVersion asks.
func netw(e *EndpointCfg, base string) string {
	if e.IPVersion == 0 {
		return base
	}
	return base + strconv.Itoa(e.IPVersion)
}

func dialer(e *EndpointCfg) *net.Dialer { return &net.Dialer{Control: guard, Resolver: resolver(e)} }

// dial opens a TCP connection to e's host:port, over TLS for rediss:// and wss-like schemes when tlsOn.
func dial(ctx context.Context, e *EndpointCfg, tlsOn bool) (net.Conn, error) {
	u, _ := url.Parse(e.URL)
	conn, err := dialer(e).DialContext(ctx, netw(e, "tcp"), u.Host)
	if err != nil || !tlsOn {
		return conn, err
	}
	tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: e.Insecure})
	if err := tc.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return tc, nil
}

// judge turns a warning into a failure unless the monitor degrades instead.
func judge(r Result, e *EndpointCfg) Result {
	if r.Success && r.Warn != "" && !e.Degrade {
		r.Success, r.Error, r.Warn = false, r.Warn, ""
	}
	return r
}

// check runs one check of e and judges it. c is the shared HTTP client.
func check(c *http.Client, e *EndpointCfg) Result {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), e.Timeout)
	defer cancel()
	r, f := probe(ctx, c, e)
	r.Time = start
	if r.Duration == 0 {
		r.Duration = time.Since(start)
	}
	if f == nil {
		f = &facts{}
	}
	f.duration, f.cert = r.Duration, r.Cert
	if r.Success {
		as, _ := parseAssertions(strings.Join(e.Assert, "\n")) // validated on save
		hard, soft := evalAll(as, f)
		switch {
		case hard != "":
			r.Success, r.Error = false, hard
		case e.MaxResponseTime > 0 && r.Duration > e.MaxResponseTime:
			r = slow(r, e)
		case e.CertDays > 0 && !r.Cert.IsZero() && time.Until(r.Cert) < time.Duration(e.CertDays)*24*time.Hour:
			r.Warn = fmt.Sprintf("TLS certificate expires %s (in %d days)", r.Cert.UTC().Format(time.DateOnly), int(time.Until(r.Cert).Hours()/24))
		case soft != "":
			r.Warn = soft
		}
	}
	if e.DomainDays > 0 {
		if d, exp := domainExpiry(e.host()); !exp.IsZero() {
			r.Domain = exp
			if r.Success && r.Warn == "" && time.Until(exp) < time.Duration(e.DomainDays)*24*time.Hour {
				r.Warn = fmt.Sprintf("domain %s expires %s (in %d days)", d, exp.UTC().Format(time.DateOnly), int(time.Until(exp).Hours()/24))
			}
		}
	}
	r = judge(r, e)
	if e.Invert {
		if r.Success {
			r.Success, r.Error, r.Warn = false, "expected to fail, but it succeeded", ""
		} else {
			r.Success, r.Error = true, ""
		}
	}
	return r
}

// probe does the kind-specific work. A pass has Success set; facts feed the assertions.
func probe(ctx context.Context, c *http.Client, e *EndpointCfg) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	ok := func(body []byte) (Result, *facts) { return Result{Success: true}, &facts{body: body} }
	switch e.Kind() {
	case "tcp":
		conn, err := dial(ctx, e, false)
		if err != nil {
			return fail(err)
		}
		conn.Close()
		return ok(nil)
	case "dns":
		ans, err := lookup(ctx, e)
		if err != nil {
			return fail(err)
		}
		if e.BodyContains != "" && !strings.Contains(ans, e.BodyContains) {
			return fail(fmt.Errorf("answer %q does not contain %q", ans, e.BodyContains))
		}
		return ok([]byte(ans))
	case "ping":
		return ping(ctx, e)
	case "tls":
		return tlsCheck(ctx, e)
	case "udp":
		return udpCheck(ctx, e)
	case "ssh":
		conn, err := dial(ctx, e, false)
		if err != nil {
			return fail(err)
		}
		defer conn.Close()
		conn.SetDeadline(deadline(ctx))
		line, err := bufio.NewReaderSize(io.LimitReader(conn, 256), 256).ReadString('\n')
		if !strings.HasPrefix(line, "SSH-") {
			return fail(fmt.Errorf("no SSH banner (got %q, %v)", strings.TrimSpace(line), err))
		}
		return containsCheck(e, strings.TrimSpace(line))
	case "ws":
		return wsCheck(ctx, c, e)
	case "docker":
		return dockerCheck(ctx, strings.TrimPrefix(e.URL, "docker://"))
	case "redis":
		return redisCheck(ctx, e)
	case "postgres":
		return postgresCheck(ctx, e)
	case "mysql":
		return mysqlCheck(ctx, e)
	case "steps":
		return stepsCheck(ctx, c, e)
	case "group":
		return fail(errors.New("group monitors are evaluated by the scheduler"))
	}
	r, f, _ := httpProbe(ctx, c, e, nil)
	return r, f
}

func deadline(ctx context.Context) time.Time { d, _ := ctx.Deadline(); return d }

// containsCheck passes when got contains BodyContains (if set).
func containsCheck(e *EndpointCfg, got string) (Result, *facts) {
	if e.BodyContains != "" && !strings.Contains(got, e.BodyContains) {
		return Result{Error: fmt.Sprintf("response %q does not contain %q", trunc(got, 80), e.BodyContains)}, nil
	}
	return Result{Success: true}, &facts{body: []byte(got)}
}

func trunc(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

const maxBody = 1 << 20

// slow marks a result over MaxResponseTime as degraded (down unless the monitor degrades instead).
func slow(r Result, e *EndpointCfg) Result {
	r.Success = true
	if e.MaxResponseTime > 0 && r.Duration > e.MaxResponseTime {
		if e.Kind() == "push" {
			r.Warn = fmt.Sprintf("run took %s, longer than %s", r.Duration.Round(time.Second), fmtDur(e.MaxResponseTime))
		} else {
			r.Warn = fmt.Sprintf("response time %s > %s", r.Duration.Round(time.Millisecond), fmtDur(e.MaxResponseTime))
		}
	}
	return r
}

// httpClient is c adjusted for e's TLS, proxy, resolver and redirect options, and a cleanup to call after use.
func httpClient(c *http.Client, e *EndpointCfg) (*http.Client, func()) {
	cl, done := *c, func() {}
	switch {
	case e.Resolver != "" || e.IPVersion != 0 || e.Proxy != "" || e.ClientCert != "":
		t := transport(e.Insecure)
		d := &net.Dialer{Timeout: 30 * time.Second, Control: guard, Resolver: resolver(e)}
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, netw(e, "tcp"), addr)
		}
		if e.Proxy != "" {
			p, _ := url.Parse(e.Proxy) // validated on save
			t.Proxy = http.ProxyURL(p)
		}
		if e.ClientCert != "" {
			cert, err := tls.X509KeyPair([]byte(e.ClientCert), []byte(e.ClientKey))
			if err == nil {
				if t.TLSClientConfig == nil {
					t.TLSClientConfig = &tls.Config{}
				}
				t.TLSClientConfig.Certificates = []tls.Certificate{cert}
			}
		}
		cl.Transport, done = t, t.CloseIdleConnections // a transport per check: close its connections afterwards
	case e.Insecure:
		cl.Transport = insecureTransport
	}
	if e.NoRedirects {
		cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &cl, done
}

// httpProbe makes e's request (with ${var} replaced from vars) and judges status and body.
func httpProbe(ctx context.Context, c *http.Client, e *EndpointCfg, vars map[string]string) (Result, *facts, error) {
	sub := func(s string) string {
		if vars == nil {
			return s
		}
		return varRe.ReplaceAllStringFunc(s, func(m string) string { return vars[m[2:len(m)-1]] })
	}
	var body io.Reader
	if e.Body != "" {
		body = strings.NewReader(sub(e.Body))
	}
	req, err := http.NewRequestWithContext(ctx, cmp(e.Method, http.MethodGet), sub(e.URL), body)
	if err != nil {
		return Result{Error: err.Error()}, nil, err
	}
	req.Header.Set("User-Agent", "Upbeat/1")
	for l := range strings.Lines(sub(e.Headers)) {
		if k, v, ok := header(l); ok && strings.EqualFold(k, "Host") {
			req.Host = v
		} else if ok {
			req.Header.Set(k, v)
		}
	}
	cl, done := httpClient(c, e)
	defer done()
	if e.OAuth != nil {
		tok, err := oauthToken(ctx, cl, e.OAuth)
		if err != nil {
			return Result{Error: "OAuth token: " + err.Error()}, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := cl.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = fmt.Errorf("%s %s: %w", ue.Op, req.URL.Redacted(), ue.Err) // no passwords from the URL in errors
		}
		return Result{Error: err.Error()}, nil, err
	}
	defer resp.Body.Close()
	r := Result{}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		r.Cert = resp.TLS.PeerCertificates[0].NotAfter
	}
	got, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	cut := ""
	if len(got) > maxBody {
		got, cut = got[:maxBody], " (only the first 1 MiB is checked)"
	}
	f := &facts{status: resp.StatusCode, body: got, header: resp.Header}
	switch {
	case err != nil:
		r.Error = "read body: " + err.Error()
	case !statusOK(resp.StatusCode, cmpInt(e.Status, 200)):
		r.Error = fmt.Sprintf("status %d, want %s", resp.StatusCode, statusText(cmpInt(e.Status, 200)))
	case e.BodyContains != "" && !bytes.Contains(got, []byte(e.BodyContains)):
		r.Error = fmt.Sprintf("body does not contain %q%s", e.BodyContains, cut)
	case e.BodyExcludes != "" && bytes.Contains(got, []byte(e.BodyExcludes)):
		r.Error = fmt.Sprintf("body contains %q", e.BodyExcludes)
	default:
		r.Success = true
	}
	return r, f, nil
}

// stepsCheck runs a multi-step check: each step must pass, and may extract values for later steps.
func stepsCheck(ctx context.Context, c *http.Client, e *EndpointCfg) (Result, *facts) {
	vars := map[string]string{}
	var f *facts
	var cert time.Time
	for i, st := range e.Steps {
		cfg := EndpointCfg{URL: st.URL, Method: st.Method, Headers: st.Headers, Body: st.Body, Status: st.Status,
			Insecure: e.Insecure, NoRedirects: e.NoRedirects, Resolver: e.Resolver, IPVersion: e.IPVersion, Proxy: e.Proxy,
			ClientCert: e.ClientCert, ClientKey: e.ClientKey, OAuth: e.OAuth}
		t0 := time.Now()
		var r Result
		r, f, _ = httpProbe(ctx, c, &cfg, vars)
		if f != nil {
			f.duration = time.Since(t0)
		}
		if r.Success {
			as, _ := parseAssertions(strings.Join(st.Assert, "\n"))
			if hard, soft := evalAll(as, f); hard != "" || soft != "" {
				r.Success, r.Error = false, cmp(hard, soft)
			}
		}
		if !r.Success {
			return Result{Error: fmt.Sprintf("step %d (%s): %s", i+1, st.Name, r.Error), Cert: cert}, nil
		}
		if cert.IsZero() || !r.Cert.IsZero() && r.Cert.Before(cert) {
			cert = r.Cert
		}
		for name, path := range st.Extract {
			if h, ok := strings.CutPrefix(path, "header:"); ok {
				vars[name] = f.header.Get(h)
				continue
			}
			if !f.parsed {
				f.parsed = true
				dec := json.NewDecoder(bytes.NewReader(f.body))
				dec.UseNumber()
				f.jsonErr = dec.Decode(&f.json)
			}
			v, found := jsonPath(f.json, path)
			if f.jsonErr != nil || !found {
				return Result{Error: fmt.Sprintf("step %d (%s): %s not found in the response", i+1, st.Name, path)}, nil
			}
			vars[name] = jsonString(v)
		}
	}
	return Result{Success: true, Cert: cert}, f
}

// oauthTokens caches client-credentials tokens by grant.
var oauthTokens = struct {
	sync.Mutex
	m map[string]oauthTok
}{m: map[string]oauthTok{}}

type oauthTok struct {
	token string
	exp   time.Time
}

func oauthToken(ctx context.Context, c *http.Client, o *OAuth) (string, error) {
	sum := sha256.Sum256([]byte(o.TokenURL + "\x00" + o.ClientID + "\x00" + o.ClientSecret + "\x00" + o.Scopes))
	k := hex.EncodeToString(sum[:])
	oauthTokens.Lock()
	t, ok := oauthTokens.m[k]
	oauthTokens.Unlock()
	if ok && time.Until(t.exp) > 30*time.Second {
		return t.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {o.ClientID}, "client_secret": {o.ClientSecret}}
	if o.Scopes != "" {
		form.Set("scope", o.Scopes)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, o.TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", err
	}
	defer resp.Body.Close()
	var v struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&v); err != nil || resp.StatusCode != 200 || v.AccessToken == "" {
		return "", fmt.Errorf("token endpoint answered %d", resp.StatusCode)
	}
	exp := time.Now().Add(time.Duration(cmpInt(int(v.ExpiresIn), 300)) * time.Second)
	oauthTokens.Lock()
	if len(oauthTokens.m) > 1000 {
		clear(oauthTokens.m)
	}
	oauthTokens.m[k] = oauthTok{v.AccessToken, exp}
	oauthTokens.Unlock()
	return v.AccessToken, nil
}

// lookup resolves e's name and returns the answers, one per line.
func lookup(ctx context.Context, e *EndpointCfg) (string, error) {
	r, name := resolver(e), strings.TrimPrefix(e.URL, "dns://")
	var ans []string
	switch e.DNSType {
	case "", "A", "AAAA":
		network := map[string]string{"": "ip", "A": "ip4", "AAAA": "ip6"}[e.DNSType]
		if e.DNSType == "" && e.IPVersion != 0 {
			network += strconv.Itoa(e.IPVersion)
		}
		ips, err := r.LookupIP(ctx, network, name)
		if err != nil {
			return "", err
		}
		for _, ip := range ips {
			ans = append(ans, ip.String())
		}
	case "CNAME":
		c, err := r.LookupCNAME(ctx, name)
		if err != nil {
			return "", err
		}
		ans = []string{c}
	case "MX":
		mx, err := r.LookupMX(ctx, name)
		if err != nil {
			return "", err
		}
		for _, x := range mx {
			ans = append(ans, fmt.Sprintf("%d %s", x.Pref, x.Host))
		}
	case "NS":
		ns, err := r.LookupNS(ctx, name)
		if err != nil {
			return "", err
		}
		for _, x := range ns {
			ans = append(ans, x.Host)
		}
	case "TXT":
		txt, err := r.LookupTXT(ctx, name)
		if err != nil {
			return "", err
		}
		ans = txt
	}
	if len(ans) == 0 {
		return "", errors.New("no records")
	}
	slices.Sort(ans)
	return strings.Join(ans, "\n"), nil
}

const pingCount = 3

// ping sends pingCount ICMP echo requests; up when any is answered. It uses unprivileged ICMP sockets
// (allowed by Docker's default net.ipv4.ping_group_range) and falls back to raw sockets (CAP_NET_RAW).
func ping(ctx context.Context, e *EndpointCfg) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	host := strings.TrimPrefix(e.URL, "ping://")
	ips, err := resolver(e).LookupNetIP(ctx, map[int]string{0: "ip", 4: "ip4", 6: "ip6"}[e.IPVersion], host)
	if err != nil {
		return fail(err)
	}
	ip := ips[0].Unmap()
	for _, x := range ips { // prefer IPv4 when either will do
		if x.Unmap().Is4() {
			ip = x.Unmap()
			break
		}
	}
	if err := blockedAddr(ip); err != nil {
		return fail(err)
	}
	netw, addr, proto, req, reply := "udp4", "0.0.0.0", 1, icmp.Type(ipv4.ICMPTypeEcho), icmp.Type(ipv4.ICMPTypeEchoReply)
	raw := "ip4:icmp"
	if ip.Is6() {
		netw, addr, proto, req, reply, raw = "udp6", "::", 58, ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply, "ip6:ipv6-icmp"
	}
	conn, err := icmp.ListenPacket(netw, addr)
	privileged := false
	if err != nil {
		if conn, err = icmp.ListenPacket(raw, addr); err != nil {
			return fail(fmt.Errorf("can't send ICMP: allow it with sysctl net.ipv4.ping_group_range=\"0 2147483647\" or CAP_NET_RAW (%v)", err))
		}
		privileged = true
	}
	defer conn.Close()
	var dst net.Addr = &net.UDPAddr{IP: ip.AsSlice()}
	if privileged {
		dst = &net.IPAddr{IP: ip.AsSlice()}
	}
	id, end := int(mrand.Uint32()&0xffff), deadline(ctx)
	buf := make([]byte, 1500)
	var got int
	var total time.Duration
	for seq := 1; seq <= pingCount && time.Now().Before(end); seq++ {
		b, _ := (&icmp.Message{Type: req, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("upbeat-ping")}}).Marshal(nil)
		sent := time.Now()
		if _, err := conn.WriteTo(b, dst); err != nil {
			return fail(err)
		}
		wait := sent.Add(time.Second)
		if end.Before(wait) {
			wait = end
		}
		conn.SetReadDeadline(wait)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				break // timed out: this packet is lost
			}
			m, err := icmp.ParseMessage(proto, buf[:n])
			if err != nil || m.Type != reply {
				continue
			}
			echo, isEcho := m.Body.(*icmp.Echo)
			if !isEcho || echo.Seq != seq || privileged && echo.ID != id || addrOf(peer) != ip {
				continue
			}
			got++
			total += time.Since(sent)
			break
		}
	}
	if got == 0 {
		return fail(fmt.Errorf("no reply from %s (%d packets)", ip, pingCount))
	}
	r := Result{Success: true, Duration: total / time.Duration(got)}
	return r, &facts{body: []byte(fmt.Sprintf("%d/%d replies", got, pingCount))}
}

// addrOf is the IP of a packet's sender.
func addrOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch x := a.(type) {
	case *net.UDPAddr:
		ip = x.IP
	case *net.IPAddr:
		ip = x.IP
	}
	v, _ := netip.AddrFromSlice(ip)
	return v.Unmap()
}

// tlsCheck opens a TLS connection, after a STARTTLS upgrade when asked, and reports the certificate.
func tlsCheck(ctx context.Context, e *EndpointCfg) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	u, _ := url.Parse(e.URL)
	conn, err := dialer(e).DialContext(ctx, netw(e, "tcp"), u.Host)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline(ctx))
	if e.StartTLS != "" {
		if err := startTLS(conn, e.StartTLS); err != nil {
			return fail(fmt.Errorf("STARTTLS (%s): %v", e.StartTLS, err))
		}
	}
	tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: e.Insecure})
	if err := tc.HandshakeContext(ctx); err != nil {
		return fail(err)
	}
	st := tc.ConnectionState()
	r := Result{Success: true}
	if len(st.PeerCertificates) > 0 {
		r.Cert = st.PeerCertificates[0].NotAfter
	}
	return r, &facts{body: []byte(tls.VersionName(st.Version))}
}

// startTLS speaks just enough of a plain-text protocol to ask the server to switch to TLS.
func startTLS(conn net.Conn, proto string) error {
	tp := textproto.NewConn(conn)
	expect := func(prefix string) error {
		line, err := tp.ReadLine()
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, prefix) {
			return fmt.Errorf("server said %q", trunc(line, 80))
		}
		return nil
	}
	switch proto {
	case "smtp":
		if _, _, err := tp.ReadResponse(220); err != nil {
			return err
		}
		if err := tp.PrintfLine("EHLO upbeat"); err != nil {
			return err
		}
		if _, _, err := tp.ReadResponse(250); err != nil {
			return err
		}
		if err := tp.PrintfLine("STARTTLS"); err != nil {
			return err
		}
		_, _, err := tp.ReadResponse(220)
		return err
	case "imap":
		if err := expect("* OK"); err != nil {
			return err
		}
		if err := tp.PrintfLine("a1 STARTTLS"); err != nil {
			return err
		}
		for { // skip untagged lines
			line, err := tp.ReadLine()
			if err != nil {
				return err
			}
			if strings.HasPrefix(line, "a1 ") {
				if !strings.HasPrefix(line, "a1 OK") {
					return fmt.Errorf("server said %q", trunc(line, 80))
				}
				return nil
			}
		}
	case "pop3":
		if err := expect("+OK"); err != nil {
			return err
		}
		if err := tp.PrintfLine("STLS"); err != nil {
			return err
		}
		return expect("+OK")
	case "ftp":
		if _, _, err := tp.ReadResponse(220); err != nil {
			return err
		}
		if err := tp.PrintfLine("AUTH TLS"); err != nil {
			return err
		}
		_, _, err := tp.ReadResponse(234)
		return err
	}
	return fmt.Errorf("unknown protocol %q", proto)
}

// udpCheck sends Body ("hex:…" for binary) and waits for an answer.
func udpCheck(ctx context.Context, e *EndpointCfg) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	payload := []byte(e.Body)
	if h, ok := strings.CutPrefix(e.Body, "hex:"); ok {
		var err error
		if payload, err = hex.DecodeString(strings.Join(strings.Fields(h), "")); err != nil {
			return fail(fmt.Errorf("payload: %v", err))
		}
	}
	u, _ := url.Parse(e.URL)
	conn, err := dialer(e).DialContext(ctx, netw(e, "udp"), u.Host)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline(ctx))
	if _, err := conn.Write(payload); err != nil {
		return fail(err)
	}
	buf := make([]byte, 64<<10)
	n, err := conn.Read(buf)
	if err != nil {
		return fail(fmt.Errorf("no answer: %v", err))
	}
	return containsCheck(e, string(buf[:n]))
}

// wsCheck opens a WebSocket; with a Body it sends it as a text message and checks the first message back.
func wsCheck(ctx context.Context, c *http.Client, e *EndpointCfg) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	u, _ := url.Parse(e.URL)
	u.Scheme = map[string]string{"ws": "http", "wss": "https"}[u.Scheme]
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	k := make([]byte, 16)
	rand.Read(k)
	key := base64.StdEncoding.EncodeToString(k)
	req.Header.Set("User-Agent", "Upbeat/1")
	for l := range strings.Lines(e.Headers) {
		if hk, v, ok := header(l); ok {
			req.Header.Set(hk, v)
		}
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	cl, done := httpClient(c, e)
	defer done()
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := cl.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fail(err)
	}
	defer resp.Body.Close()
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		return fail(fmt.Errorf("no WebSocket upgrade (status %d)", resp.StatusCode))
	}
	r := Result{Success: true}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		r.Cert = resp.TLS.PeerCertificates[0].NotAfter
	}
	rw, isRW := resp.Body.(io.ReadWriteCloser)
	if e.Body == "" || !isRW {
		return r, &facts{}
	}
	defer wsWrite(rw, 0x8, nil) // close
	if err := wsWrite(rw, 0x1, []byte(e.Body)); err != nil {
		return fail(err)
	}
	msg, err := wsRead(rw)
	if err != nil {
		return fail(fmt.Errorf("no message back: %v", err))
	}
	res, f := containsCheck(e, string(msg))
	res.Cert = r.Cert
	return res, f
}

// wsWrite sends one masked frame (clients must mask).
func wsWrite(w io.Writer, op byte, data []byte) error {
	h := []byte{0x80 | op}
	switch n := len(data); {
	case n < 126:
		h = append(h, 0x80|byte(n))
	case n < 1<<16:
		h = append(h, 0x80|126, byte(n>>8), byte(n))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 0x80|127), uint64(n))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	h = append(h, mask...)
	b := slices.Clone(data)
	for i := range b {
		b[i] ^= mask[i%4]
	}
	_, err := w.Write(append(h, b...))
	return err
}

// wsRead returns the payload of the next data frame (up to 64 KiB), skipping control frames.
func wsRead(r io.Reader) ([]byte, error) {
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(r, h); err != nil {
			return nil, err
		}
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			b := make([]byte, 2)
			if _, err := io.ReadFull(r, b); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b))
		case 127:
			b := make([]byte, 8)
			if _, err := io.ReadFull(r, b); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(b)
		}
		if n > 64<<10 {
			return nil, errors.New("message over 64 KiB")
		}
		var mask []byte
		if h[1]&0x80 != 0 {
			mask = make([]byte, 4)
			if _, err := io.ReadFull(r, mask); err != nil {
				return nil, err
			}
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, err
		}
		if mask != nil {
			for i := range data {
				data[i] ^= mask[i%4]
			}
		}
		switch op := h[0] & 0x0f; op {
		case 0x8:
			return nil, errors.New("closed by server")
		case 0x9, 0xA: // ping, pong
			continue
		}
		return data, nil
	}
}

// dockerSocket is the Docker Engine API socket, from the config file.
var dockerSocket = "/var/run/docker.sock"

var dockerClient = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", dockerSocket)
}}}

// dockerCheck is up while the container runs and, when it has a health check, is healthy.
func dockerCheck(ctx context.Context, name string) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/"+url.PathEscape(name)+"/json", nil)
	resp, err := dockerClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fail(fmt.Errorf("Docker API at %s: %v", dockerSocket, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return fail(fmt.Errorf("no container %q", name))
	}
	var v struct {
		State struct {
			Status  string
			Running bool
			Health  *struct{ Status string }
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v); err != nil || resp.StatusCode != 200 {
		return fail(fmt.Errorf("Docker API answered %d", resp.StatusCode))
	}
	switch {
	case !v.State.Running:
		return fail(fmt.Errorf("container is %s", v.State.Status))
	case v.State.Health != nil && v.State.Health.Status != "healthy":
		return fail(fmt.Errorf("container is %s", v.State.Health.Status))
	}
	return Result{Success: true}, &facts{body: []byte(v.State.Status)}
}

// redisCheck sends AUTH (when the URL has a password) and PING, and wants PONG.
func redisCheck(ctx context.Context, e *EndpointCfg) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	u, _ := url.Parse(e.URL)
	conn, err := dial(ctx, e, u.Scheme == "rediss")
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline(ctx))
	br := bufio.NewReader(conn)
	cmd := func(args ...string) (string, error) {
		var b strings.Builder
		fmt.Fprintf(&b, "*%d\r\n", len(args))
		for _, a := range args {
			fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
		}
		if _, err := conn.Write([]byte(b.String())); err != nil {
			return "", err
		}
		line, err := br.ReadString('\n')
		return strings.TrimSpace(line), err
	}
	if pw, ok := u.User.Password(); ok {
		args := []string{"AUTH", pw}
		if name := u.User.Username(); name != "" {
			args = []string{"AUTH", name, pw}
		}
		if line, err := cmd(args...); err != nil || !strings.HasPrefix(line, "+") {
			return fail(fmt.Errorf("AUTH failed: %s", cmp(line, fmt.Sprint(err))))
		}
	}
	line, err := cmd("PING")
	if err != nil {
		return fail(err)
	}
	if line != "+PONG" {
		return fail(fmt.Errorf("PING answered %q", trunc(line, 80)))
	}
	return Result{Success: true}, &facts{body: []byte(line)}
}

// postgresCheck asks the server to start a session: any authentication request or login error means it is
// accepting connections; "starting up", "shutting down" and "too many connections" mean it isn't.
func postgresCheck(ctx context.Context, e *EndpointCfg) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	u, _ := url.Parse(e.URL)
	conn, err := dial(ctx, e, false)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline(ctx))
	if _, err := conn.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil { // SSLRequest
		return fail(err)
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(conn, b); err != nil {
		return fail(fmt.Errorf("no answer to SSLRequest: %v", err))
	}
	if b[0] == 'S' {
		tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true}) // only asks "is it up?"
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail(err)
		}
		conn = tc
	} else if b[0] != 'N' {
		return fail(fmt.Errorf("not a PostgreSQL server (answered %q)", b[0]))
	}
	user := cmp(u.User.Username(), "upbeat")
	msg := binary.BigEndian.AppendUint32(nil, 196608)
	msg = append(msg, "user\x00"+user+"\x00database\x00postgres\x00application_name\x00upbeat\x00\x00"...)
	if _, err := conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(msg)+4)), msg...)); err != nil {
		return fail(err)
	}
	h := make([]byte, 5)
	if _, err := io.ReadFull(conn, h); err != nil {
		return fail(err)
	}
	switch h[0] {
	case 'R':
		return Result{Success: true}, &facts{body: []byte("accepting connections")}
	case 'E':
		n := min(int(binary.BigEndian.Uint32(h[1:]))-4, 4096)
		body := make([]byte, max(n, 0))
		io.ReadFull(conn, body)
		fields := map[byte]string{}
		for _, f := range bytes.Split(body, []byte{0}) {
			if len(f) > 1 {
				fields[f[0]] = string(f[1:])
			}
		}
		if c := fields['C']; c == "57P03" || c == "53300" || strings.HasPrefix(c, "08") {
			return fail(fmt.Errorf("%s (%s)", fields['M'], c))
		}
		return Result{Success: true}, &facts{body: []byte(fields['M'])} // e.g. no such user: the server itself answers
	}
	return fail(fmt.Errorf("unexpected answer %q", h[0]))
}

// mysqlCheck reads the server greeting: a handshake means up, an error packet (too many connections, host blocked) down.
func mysqlCheck(ctx context.Context, e *EndpointCfg) (Result, *facts) {
	fail := func(err error) (Result, *facts) { return Result{Error: err.Error()}, nil }
	conn, err := dial(ctx, e, false)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline(ctx))
	h := make([]byte, 4)
	if _, err := io.ReadFull(conn, h); err != nil {
		return fail(fmt.Errorf("no greeting: %v", err))
	}
	n := min(int(h[0])|int(h[1])<<8|int(h[2])<<16, 4096)
	p := make([]byte, n)
	if _, err := io.ReadFull(conn, p); err != nil || n == 0 {
		return fail(fmt.Errorf("short greeting: %v", err))
	}
	switch p[0] {
	case 0x0a:
		ver, _, _ := bytes.Cut(p[1:], []byte{0})
		return Result{Success: true}, &facts{body: ver}
	case 0xff:
		msg := ""
		if len(p) > 3 {
			msg = string(p[3:])
		}
		return fail(fmt.Errorf("server refused: %s", trunc(strings.TrimPrefix(msg, "#"), 120)))
	}
	return fail(fmt.Errorf("not a MySQL server (protocol %d)", p[0]))
}

// domains caches registration expiry by registered domain.
var domains = struct {
	sync.Mutex
	m map[string]domainInfo
}{m: map[string]domainInfo{}}

type domainInfo struct {
	exp     time.Time
	checked time.Time
}

var rdapClient = &http.Client{Timeout: 15 * time.Second, Transport: transport(false)}

// rdapBase answers RDAP queries for every TLD by redirecting to the registry (tests replace it).
var rdapBase = "https://rdap.org/domain/"

// domainExpiry returns host's registered domain and its expiry from RDAP, cached for 12 hours. Zero when unknown.
func domainExpiry(host string) (string, time.Time) {
	d, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(strings.ToLower(host), "."))
	if err != nil || net.ParseIP(host) != nil {
		return "", time.Time{}
	}
	domains.Lock()
	info, ok := domains.m[d]
	stale := !ok || time.Since(info.checked) > 12*time.Hour || info.exp.IsZero() && time.Since(info.checked) > time.Hour
	if stale {
		info.checked = time.Now() // one lookup at a time per domain
		domains.m[d] = info
	}
	domains.Unlock()
	if !stale {
		return d, info.exp
	}
	exp := rdapExpiry(d)
	domains.Lock()
	if !exp.IsZero() || !ok {
		info.exp = exp
	}
	domains.m[d] = info
	domains.Unlock()
	return d, info.exp
}

func rdapExpiry(d string) time.Time {
	resp, err := rdapClient.Get(rdapBase + d)
	if err != nil {
		return time.Time{}
	}
	defer resp.Body.Close()
	var v struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v) != nil {
		return time.Time{}
	}
	for _, ev := range v.Events {
		if ev.Action == "expiration" {
			t, _ := time.Parse(time.RFC3339, ev.Date)
			return t
		}
	}
	return time.Time{}
}
