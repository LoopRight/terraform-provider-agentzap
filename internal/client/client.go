// Package client talks to the agent-zap portal's administration API (/api/v1/admin) with an organisation API
// token (azt_…) or, in GitHub Actions, short-lived access tokens from the portal's token exchange (OIDCTokenSource).
// It also holds the org signing key, when configured, to approve devices: the key never leaves this process, only
// signatures are sent.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	Portal string
	Org    string
	// Tokens gives the bearer token for each request: a StaticToken (API token) or an OIDCTokenSource.
	Tokens TokenSource
	// Key signs device approvals: the root org key or a signing key (sub-key); nil when none is configured.
	Key  *ApprovalKey
	HTTP *http.Client
	// UserAgent identifies the provider version.
	UserAgent string
}

// Error is a non-2xx answer from the portal.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("agent-zap portal: %d %s", e.Status, e.Message) }

// IsNotFound reports a 404 from the portal.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

func New(portal, org, token string) *Client {
	return NewWithTokens(portal, org, StaticToken(token))
}

// NewWithTokens is New with another token source (OIDCTokenSource in GitHub Actions).
func NewWithTokens(portal, org string, tokens TokenSource) *Client {
	return &Client{Portal: strings.TrimRight(portal, "/"), Org: org, Tokens: tokens, HTTP: &http.Client{Timeout: 60 * time.Second}, UserAgent: "terraform-provider-agentzap"}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var payload []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		payload = b
	}
	res, raw, err := c.send(ctx, method, path, payload)
	// an access token the portal no longer takes (its trusted identity was replaced, or it expired early): exchange
	// a new one and try once more
	if err == nil && res.StatusCode == http.StatusUnauthorized {
		if inv, ok := c.Tokens.(invalidator); ok {
			inv.Invalidate()
			res, raw, err = c.send(ctx, method, path, payload)
		}
	}
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(raw))
		}
		return &Error{Status: res.StatusCode, Message: e.Error}
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *Client) send(ctx context.Context, method, path string, payload []byte) (*http.Response, []byte, error) {
	token, err := c.Tokens.Token(ctx)
	if err != nil {
		return nil, nil, err
	}
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Portal+"/api/v1/admin"+path, body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", c.UserAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	return res, raw, err
}

func esc(s string) string { return url.PathEscape(s) }

// ---- organisation ----

type Org struct {
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	Domain    string `json:"domain"`
	MucDomain string `json:"mucDomain"`
	// the org public key (both halves, base64); nil until an admin created it
	OrgPub            *OrgPub `json:"orgPub"`
	OrgKeyFingerprint *string `json:"orgKeyFingerprint"`
}

// OrgPub is the org's public key as the portal has it (packages/protocol OrgPub).
type OrgPub struct {
	Mldsa string `json:"mldsa"`
	Slh   string `json:"slh"`
}

func (c *Client) Org_(ctx context.Context) (*Org, error) {
	var o Org
	if err := c.do(ctx, "GET", "/org", nil, &o); err != nil {
		return nil, err
	}
	if c.Org != "" && o.Slug != c.Org {
		return nil, fmt.Errorf("the token belongs to organisation %q, not %q", o.Slug, c.Org)
	}
	return &o, nil
}

// ---- members and invites ----

type Member struct {
	Username    string  `json:"username"`
	Jid         string  `json:"jid"`
	DisplayName string  `json:"displayName"`
	Email       *string `json:"email"`
	Kind        string  `json:"kind"`
	IsAdmin     bool    `json:"isAdmin"`
	GithubLogin *string `json:"githubLogin"`
	Devices     int     `json:"devices"`
}

func (c *Client) Members(ctx context.Context) ([]Member, error) {
	var r struct {
		Members []Member `json:"members"`
	}
	err := c.do(ctx, "GET", "/members", nil, &r)
	return r.Members, err
}

// MemberByEmail finds a member by e-mail (case-insensitive); nil if there is none.
func (c *Client) MemberByEmail(ctx context.Context, email string) (*Member, error) {
	ms, err := c.Members(ctx)
	if err != nil {
		return nil, err
	}
	for i := range ms {
		if ms[i].Email != nil && strings.EqualFold(*ms[i].Email, email) {
			return &ms[i], nil
		}
	}
	return nil, nil
}

func (c *Client) MemberByUsername(ctx context.Context, username string) (*Member, error) {
	ms, err := c.Members(ctx)
	if err != nil {
		return nil, err
	}
	for i := range ms {
		if ms[i].Username == username {
			return &ms[i], nil
		}
	}
	return nil, nil
}

type MemberUpdate struct {
	Admin *bool `json:"admin,omitempty"`
	// GithubLogin: "" clears it.
	GithubLogin *string `json:"-"`
}

func (c *Client) UpdateMember(ctx context.Context, username string, u MemberUpdate) error {
	body := map[string]any{}
	if u.Admin != nil {
		body["admin"] = *u.Admin
	}
	if u.GithubLogin != nil {
		if *u.GithubLogin == "" {
			body["githubLogin"] = nil
		} else {
			body["githubLogin"] = *u.GithubLogin
		}
	}
	return c.do(ctx, "PATCH", "/members/"+esc(username), body, nil)
}

func (c *Client) RemoveMember(ctx context.Context, username string) error {
	return c.do(ctx, "DELETE", "/members/"+esc(username), nil, nil)
}

type Invite struct {
	Email     string `json:"email"`
	Role      string `json:"role"`
	InvitedBy string `json:"invitedBy"`
	CreatedAt string `json:"createdAt"`
	Status    string `json:"status"`
}

func (c *Client) Invites(ctx context.Context) ([]Invite, error) {
	var r struct {
		Invites []Invite `json:"invites"`
	}
	err := c.do(ctx, "GET", "/invites", nil, &r)
	return r.Invites, err
}

func (c *Client) Invite(ctx context.Context, email string, admin bool, firstName, lastName string) error {
	body := map[string]any{"email": email, "admin": admin}
	if firstName != "" {
		body["firstName"] = firstName
	}
	if lastName != "" {
		body["lastName"] = lastName
	}
	return c.do(ctx, "POST", "/invites", body, nil)
}

// ---- bots ----

type Bot struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Jid      string `json:"jid"`
}

func (c *Client) CreateBot(ctx context.Context, username, displayName string) (*Bot, error) {
	var b Bot
	err := c.do(ctx, "POST", "/bots", map[string]any{"username": username, "displayName": displayName}, &b)
	return &b, err
}

// ---- channels ----

type Channel struct {
	Name     string   `json:"name"`
	Jid      string   `json:"jid"`
	Topic    string   `json:"topic"`
	IsPublic bool     `json:"isPublic"`
	Archived bool     `json:"archived"`
	Members  []string `json:"members"`
	Repos    []string `json:"repos"`
}

func (c *Client) Channels(ctx context.Context) ([]Channel, error) {
	var r struct {
		Channels []Channel `json:"channels"`
	}
	err := c.do(ctx, "GET", "/channels", nil, &r)
	return r.Channels, err
}

// Channel returns a channel by name; a *Error with status 404 if there is none.
func (c *Client) Channel(ctx context.Context, name string) (*Channel, error) {
	var ch Channel
	if err := c.do(ctx, "GET", "/channels/"+esc(name), nil, &ch); err != nil {
		return nil, err
	}
	return &ch, nil
}

func (c *Client) CreateChannel(ctx context.Context, name, topic string, public bool) error {
	return c.do(ctx, "POST", "/channels", map[string]any{"name": name, "topic": topic, "isPublic": public}, nil)
}

func (c *Client) UpdateChannel(ctx context.Context, name string, topic *string, public *bool) error {
	body := map[string]any{}
	if topic != nil {
		body["topic"] = *topic
	}
	if public != nil {
		body["isPublic"] = *public
	}
	return c.do(ctx, "PATCH", "/channels/"+esc(name), body, nil)
}

func (c *Client) ArchiveChannel(ctx context.Context, name string, archived bool) error {
	return c.do(ctx, "POST", "/channels/"+esc(name)+"/archive", map[string]any{"archived": archived}, nil)
}

func (c *Client) AddChannelMember(ctx context.Context, channel, username string) error {
	return c.do(ctx, "POST", "/channels/"+esc(channel)+"/members", map[string]any{"username": username}, nil)
}

func (c *Client) RemoveChannelMember(ctx context.Context, channel, username string) error {
	return c.do(ctx, "DELETE", "/channels/"+esc(channel)+"/members", map[string]any{"username": username}, nil)
}

func (c *Client) AddRepo(ctx context.Context, channel, repo string) error {
	return c.do(ctx, "POST", "/channels/"+esc(channel)+"/repos", map[string]any{"repo": repo}, nil)
}

func (c *Client) RemoveRepo(ctx context.Context, channel, repo string) error {
	return c.do(ctx, "DELETE", "/channels/"+esc(channel)+"/repos", map[string]any{"repo": repo}, nil)
}

// ---- devices ----

type Device struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Username    string  `json:"username"`
	Kind        string  `json:"kind"`
	Status      string  `json:"status"`
	Fingerprint string  `json:"fingerprint"`
	CreatedAt   string  `json:"createdAt"`
	LastSeenAt  *string `json:"lastSeenAt"`
	ApproveURL  *string `json:"approveUrl"`
	Jid         string  `json:"jid"`
	// the device's base64 ML-DSA-87 signature key: what an approval signature covers
	SigPub string `json:"sigPub"`
	// "member" or "post-only" (empty means member): for a pending device the role it requested at registration,
	// for an approved one the attested role
	Role string `json:"role"`
}

// RoleOrMember is the device's role, "member" when the portal sends none.
func (d *Device) RoleOrMember() string {
	if d.Role == "" {
		return RoleMember
	}
	return d.Role
}

func (c *Client) Devices(ctx context.Context, status string) ([]Device, error) {
	var r struct {
		Devices []Device `json:"devices"`
	}
	q := ""
	if status != "" {
		q = "?status=" + url.QueryEscape(status)
	}
	err := c.do(ctx, "GET", "/devices"+q, nil, &r)
	return r.Devices, err
}

func (c *Client) Device(ctx context.Context, id string) (*Device, error) {
	ds, err := c.Devices(ctx, "")
	if err != nil {
		return nil, err
	}
	for i := range ds {
		if ds[i].ID == id {
			return &ds[i], nil
		}
	}
	return nil, nil
}

// ApproveDevice sends an approval: orgSig (ML-DSA-87) and orgSigSlh (SLH-DSA-SHA2-256s) over the attestation bytes
// for role; role is sent only when not member.
// ApproveDevice sends an approval. signer is the signing key's id when a signing key signed, "" for the root org key.
func (c *Client) ApproveDevice(ctx context.Context, id, orgSig, orgSigSlh, role, signer string) error {
	body := withRole(map[string]any{"orgSig": orgSig, "orgSigSlh": orgSigSlh}, role)
	if signer != "" {
		body["signer"] = signer
	}
	return c.do(ctx, "POST", "/devices/"+esc(id)+"/approve", body, nil)
}

// SigningKeys is the organisation's signing keys as the portal lists them (GET /admin/signing-keys): their newest
// certificates and every revocation. The portal is not trusted: verify each against the root key.
type SigningKeys struct {
	SigningKeys []struct {
		Certificate Certificate `json:"certificate"`
	} `json:"signingKeys"`
	Revocations []Revocation `json:"revocations"`
}

func (c *Client) SigningKeys(ctx context.Context) (*SigningKeys, error) {
	var out SigningKeys
	if err := c.do(ctx, "GET", "/signing-keys", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func withRole(body map[string]any, role string) map[string]any {
	if role != "" && role != RoleMember {
		body["role"] = role
	}
	return body
}

func (c *Client) RevokeDevice(ctx context.Context, id string) error {
	return c.do(ctx, "POST", "/devices/"+esc(id)+"/revoke", map[string]any{}, nil)
}

// Retention is the organisation's message retention: days the server keeps the encrypted archive (nil: forever).
type Retention struct {
	MessageRetentionDays *int64 `json:"messageRetentionDays"`
	LocalRetention       bool   `json:"localRetention"`
	Enforced             bool   `json:"enforced"`
}

func (c *Client) Retention(ctx context.Context) (*Retention, error) {
	var r Retention
	return &r, c.do(ctx, "GET", "/retention", nil, &r)
}

// SetRetention sets both values; days nil keeps the archive forever.
func (c *Client) SetRetention(ctx context.Context, days *int64, local bool) (*Retention, error) {
	var r Retention
	return &r, c.do(ctx, "PATCH", "/retention", map[string]any{"messageRetentionDays": days, "localRetention": local}, &r)
}
