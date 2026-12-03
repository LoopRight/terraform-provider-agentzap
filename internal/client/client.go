// Package client talks to the agent-zap portal's administration API (/api/v1/admin) with an organisation API
// token (azt_…). It also holds the org signing key, when configured, to approve devices: the key never leaves this
// process, only signatures are sent.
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
	Token  string
	// OrgKey signs device approvals; nil when the provider has no org key configured.
	OrgKey *OrgKey
	HTTP   *http.Client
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
	return &Client{Portal: strings.TrimRight(portal, "/"), Org: org, Token: token, HTTP: &http.Client{Timeout: 60 * time.Second}, UserAgent: "terraform-provider-agentzap"}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Portal+"/api/v1/admin"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("User-Agent", c.UserAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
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

func esc(s string) string { return url.PathEscape(s) }

// ---- organisation ----

type Org struct {
	Slug              string  `json:"slug"`
	Name              string  `json:"name"`
	Domain            string  `json:"domain"`
	MucDomain         string  `json:"mucDomain"`
	OrgPub            *string `json:"orgPub"`
	OrgKeyFingerprint *string `json:"orgKeyFingerprint"`
	// post-quantum halves of a hybrid org key (null until the org upgraded) and the "require post-quantum" policy
	OrgPqPub *struct {
		Mldsa string `json:"mldsa"`
		Slh   string `json:"slh"`
	} `json:"orgPqPub"`
	RequirePq bool `json:"requirePq"`
}

func (c *Client) Org_(ctx context.Context) (*Org, error) {
	var o Org
	if err := c.do(ctx, "GET", "/org", nil, &o); err != nil {
		return nil, err
	}
	if c.Org != "" && o.Slug != c.Org {
		return nil, fmt.Errorf("the API token belongs to organisation %q, not %q", o.Slug, c.Org)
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
	SigPub      string  `json:"sigPub"`
	// the device's ML-DSA-87 key (post-quantum groups) and its attestation: "v1", "v2" or null
	SigPubPq    *string `json:"sigPubPq"`
	Attestation *string `json:"attestation"`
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

// ApproveDevice sends a v1 approval; role is the role the signature covers (sent only when not member).
func (c *Client) ApproveDevice(ctx context.Context, id, orgSig, role string) error {
	return c.do(ctx, "POST", "/devices/"+esc(id)+"/approve", withRole(map[string]any{"orgSig": orgSig}, role), nil)
}

// ApproveDeviceV2 sends a hybrid (post-quantum) approval: Ed25519 + ML-DSA-65 + SLH-DSA signatures over the bytes
// for role (sent only when not member).
func (c *Client) ApproveDeviceV2(ctx context.Context, id, orgSig, orgSigPq, orgSigSlh, role string) error {
	return c.do(ctx, "POST", "/devices/"+esc(id)+"/approve", withRole(map[string]any{"orgSig": orgSig, "orgSigPq": orgSigPq, "orgSigSlh": orgSigSlh}, role), nil)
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
