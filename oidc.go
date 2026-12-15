package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

// OIDCConfig turns on "Log in with …" through an OpenID Connect provider (Google, Microsoft, Keycloak, Authentik, …).
// Accounts are matched by verified email; unknown emails get a viewer account unless NoRegister is set.
type OIDCConfig struct {
	Name           string   `yaml:"name"`            // shown on the button, e.g. "Google"
	Issuer         string   `yaml:"issuer"`          // e.g. https://accounts.google.com
	ClientID       string   `yaml:"client_id"`       //
	ClientSecret   string   `yaml:"client_secret"`   //
	RedirectURL    string   `yaml:"redirect_url"`    // default <site>/login/oidc/callback
	Scopes         []string `yaml:"scopes"`          // default openid email profile
	AllowedDomains []string `yaml:"allowed_domains"` // only emails in these domains; empty = any
	GroupsClaim    string   `yaml:"groups_claim"`    // default "groups"
	AdminGroup     string   `yaml:"admin_group"`     // members are admins, others viewers (checked at every login); empty = keep roles
	NoRegister     bool     `yaml:"no_register"`     // only existing accounts may log in
}

func (c *OIDCConfig) validate() error {
	if c == nil {
		return nil
	}
	if c.Issuer == "" || c.ClientID == "" {
		return errors.New("oidc needs issuer and client_id")
	}
	c.Name = cmp(c.Name, "single sign-on")
	c.GroupsClaim = cmp(c.GroupsClaim, "groups")
	if len(c.Scopes) == 0 {
		c.Scopes = []string{oidc.ScopeOpenID, "email", "profile"}
	}
	return nil
}

type oidcClient struct {
	cfg      *OIDCConfig
	mu       sync.Mutex
	provider *oidc.Provider
}

// get discovers the provider on first use (and again after a failure).
func (o *oidcClient) get(ctx context.Context) (*oidc.Provider, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.provider, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, o.cfg.Issuer)
	if err != nil {
		return nil, err
	}
	o.provider = p
	return p, nil
}

func (s *server) oauthCfg(r *http.Request, p *oidc.Provider) *oauth2.Config {
	c := s.oidc.cfg
	return &oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: p.Endpoint(), Scopes: c.Scopes,
		RedirectURL: cmp(c.RedirectURL, s.base(r)+"/login/oidc/callback")}
}

type oidcState struct {
	State, Nonce, Verifier, Next string
	Exp                          int64
}

// sealState signs the login state for a short-lived cookie.
func (s *server) sealState(v oidcState) string {
	b, _ := json.Marshal(v)
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte("oidc|"))
	mac.Write(b)
	return base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *server) openState(val string) (oidcState, bool) {
	var v oidcState
	p, sig, _ := strings.Cut(val, ".")
	b, err1 := base64.RawURLEncoding.DecodeString(p)
	got, err2 := base64.RawURLEncoding.DecodeString(sig)
	if err1 != nil || err2 != nil {
		return v, false
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte("oidc|"))
	mac.Write(b)
	if !hmac.Equal(got, mac.Sum(nil)) || json.Unmarshal(b, &v) != nil || time.Now().Unix() > v.Exp {
		return v, false
	}
	return v, true
}

func (s *server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.NotFound(w, r)
		return
	}
	p, err := s.oidc.get(r.Context())
	if err != nil {
		log.Printf("oidc discovery: %v", err)
		s.render(w, r, http.StatusBadGateway, "login", page{Title: "Log in", Error: "Single sign-on is unavailable right now. Try again soon."})
		return
	}
	st := oidcState{State: newToken(), Nonce: newToken(), Verifier: oauth2.GenerateVerifier(), Next: safeNext(r.FormValue("next")), Exp: time.Now().Add(10 * time.Minute).Unix()}
	http.SetCookie(w, &http.Cookie{Name: "oidc", Value: s.sealState(st), Path: "/login/oidc", MaxAge: 600, HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, s.oauthCfg(r, p).AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)), http.StatusSeeOther)
}

var nonUser = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func (s *server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string, args ...any) {
		log.Printf("oidc login from %s: "+msg, append([]any{s.clientIP(r)}, args...)...)
		s.render(w, r, http.StatusUnauthorized, "login", page{Title: "Log in", Error: "Single sign-on didn't work. " + fmt.Sprintf(msg, args...)})
	}
	if s.oidc == nil {
		http.NotFound(w, r)
		return
	}
	c, err := r.Cookie("oidc")
	if err != nil {
		fail("The sign-in took too long or cookies are off: start again.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "oidc", Path: "/login/oidc", MaxAge: -1, HttpOnly: true, Secure: s.https(r), SameSite: http.SameSiteLaxMode})
	st, ok := s.openState(c.Value)
	if !ok || r.FormValue("state") != st.State {
		fail("The sign-in took too long: start again.")
		return
	}
	if e := r.FormValue("error"); e != "" {
		fail("The provider said: %s.", trunc(cmp(r.FormValue("error_description"), e), 200))
		return
	}
	p, err := s.oidc.get(r.Context())
	if err != nil {
		fail("The provider can't be reached.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	tok, err := s.oauthCfg(r, p).Exchange(ctx, r.FormValue("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		fail("The provider refused the code.")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: s.oidc.cfg.ClientID}).Verify(ctx, raw)
	if err != nil || idt.Nonce != st.Nonce {
		fail("The identity token is not valid.")
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		fail("The identity token is not valid.")
		return
	}
	email, _ := claims["email"].(string)
	if v, ok := claims["email_verified"].(bool); email == "" || ok && !v {
		fail("Your account has no verified email address.")
		return
	}
	email = strings.ToLower(email)
	cfg := s.oidc.cfg
	if _, domain, _ := strings.Cut(email, "@"); len(cfg.AllowedDomains) > 0 && !slices.ContainsFunc(cfg.AllowedDomains, func(d string) bool { return strings.EqualFold(d, domain) }) {
		fail("%s may not log in here.", email)
		return
	}
	var admin *bool
	if cfg.AdminGroup != "" {
		in := false
		switch g := claims[cfg.GroupsClaim].(type) {
		case []any:
			in = slices.ContainsFunc(g, func(x any) bool { return x == cfg.AdminGroup })
		case string:
			in = g == cfg.AdminGroup
		}
		admin = &in
	}
	name, err := s.oidcUser(email, claims, admin)
	if err != nil {
		fail("%s", err.Error())
		return
	}
	log.Printf("oidc login %q (%s) from %s", name, email, s.clientIP(r))
	s.startSession(w, r, name)
	http.Redirect(w, r, st.Next, http.StatusSeeOther)
}

// oidcUser finds the account with this email, or makes one, and returns its name.
func (s *server) oidcUser(email string, claims map[string]any, admin *bool) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(newToken()), bcryptCost) // a password nobody knows: they log in through the provider
	if err != nil {
		return "", err
	}
	var name string
	err = s.m.edit(func() error {
		i := slices.IndexFunc(s.m.users, func(u User) bool { return strings.EqualFold(u.Email, email) })
		if i < 0 {
			if s.oidc.cfg.NoRegister && len(s.m.users) > 0 {
				return fmt.Errorf("there is no account for %s: ask an administrator to add one", email)
			}
			base, _ := claims["preferred_username"].(string)
			if base = strings.Trim(nonUser.ReplaceAllString(base, ""), ".-"); !userRe.MatchString(base) {
				base, _, _ = strings.Cut(email, "@")
				base = strings.Trim(nonUser.ReplaceAllString(base, ""), ".-")
			}
			base = cmp(base, "user")
			if len(base) > 28 {
				base = base[:28]
			}
			if len(base) < 2 {
				base += "-1"
			}
			name = base
			for n := 2; slices.ContainsFunc(s.m.users, func(u User) bool { return strings.EqualFold(u.Name, name) }); n++ {
				name = fmt.Sprintf("%s-%d", base, n)
			}
			s.m.users = append(s.m.users, User{Name: name, PasswordHash: string(hash), Email: email, Admin: len(s.m.users) == 0})
			i = len(s.m.users) - 1
		}
		if admin != nil {
			s.m.users[i].Admin = *admin
		}
		name = s.m.users[i].Name
		return nil
	})
	return name, err
}
