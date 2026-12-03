package client

import (
	"context"
	"strings"
)

// ---- inbound e-mail (agent-zap docs/inbound-email.md) ----

// InboundPolicy is who may send to one address (every sender must also pass SPF/DKIM/DMARC).
type InboundPolicy struct {
	Anyone  bool     `json:"anyone"`
	Members bool     `json:"members"`
	Allow   []string `json:"allow"`
	Urgent  bool     `json:"urgent"`
}

// InboundAddress is a member's or a channel's address.
type InboundAddress struct {
	ID      string        `json:"id"`
	Kind    string        `json:"kind"`
	Name    string        `json:"name"`
	Address *string       `json:"address"`
	Alias   *string       `json:"alias"`
	Enabled bool          `json:"enabled"`
	Active  bool          `json:"active"`
	Policy  InboundPolicy `json:"policy"`
}

// MailSender is the organisation's post-only mail sender (the bot `mail`) and its device.
type MailSender struct {
	Jid      string  `json:"jid"`
	Exists   bool    `json:"exists"`
	DeviceID *string `json:"deviceId"`
	Status   string  `json:"status"`
	Role     *string `json:"role"`
}

// InboundEmail is the organisation's inbound e-mail settings.
type InboundEmail struct {
	Enabled          bool             `json:"enabled"`
	Domain           string           `json:"domain"`
	Available        bool             `json:"available"`
	BridgeConfigured bool             `json:"bridgeConfigured"`
	Sender           MailSender       `json:"sender"`
	Members          []InboundAddress `json:"members"`
	Channels         []InboundAddress `json:"channels"`
}

// Find returns the member's (kind "member") or channel's address by name, or nil.
func (s *InboundEmail) Find(kind, name string) *InboundAddress {
	list := s.Members
	if kind == "channel" {
		list = s.Channels
	}
	name = strings.TrimPrefix(strings.ToLower(name), "#")
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

func (c *Client) InboundEmail(ctx context.Context) (*InboundEmail, error) {
	var r InboundEmail
	return &r, c.do(ctx, "GET", "/inbound-email", nil, &r)
}

// SetInboundEmail turns inbound e-mail on or off for the organisation (on creates the bot `mail`).
func (c *Client) SetInboundEmail(ctx context.Context, enabled bool) (*InboundEmail, error) {
	var r InboundEmail
	return &r, c.do(ctx, "PATCH", "/inbound-email", map[string]any{"enabled": enabled}, &r)
}

// SetInboundAddress changes one address: kind "member" (a username) or "channel" (a channel name).
func (c *Client) SetInboundAddress(ctx context.Context, kind, name string, enabled bool, p InboundPolicy) (*InboundAddress, error) {
	path := "/inbound-email/members/"
	if kind == "channel" {
		path = "/inbound-email/channels/"
	}
	if p.Allow == nil {
		p.Allow = []string{}
	}
	var r InboundAddress
	return &r, c.do(ctx, "PATCH", path+esc(strings.TrimPrefix(name, "#")), map[string]any{"enabled": enabled, "policy": p}, &r)
}
