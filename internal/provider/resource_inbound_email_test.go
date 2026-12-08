package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"github.com/LoopRight/terraform-provider-agentzap/internal/client"
)

// The client's inbound e-mail calls against a stand-in for the portal's admin API: paths, bodies, and the answers it
// reads back. (TestAccInboundEmail runs the resource against a real portal.)
func TestInboundEmailClient(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	enabled := false
	addr := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer azt_test" {
			w.WriteHeader(401)
			return
		}
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
		w.Header().Set("Content-Type", "application/json")
		settings := func() map[string]any {
			return map[string]any{
				"enabled": enabled, "domain": "acme.agentzap.io", "available": true, "bridgeConfigured": true,
				"sender":   map[string]any{"jid": "mail@acme.agentzap.io", "exists": enabled, "deviceId": nil, "status": "none", "role": nil},
				"members":  []any{map[string]any{"id": "u1", "kind": "user", "name": "alice", "address": "alice@acme.agentzap.io", "alias": nil, "enabled": true, "active": enabled, "policy": map[string]any{"anyone": false, "members": true, "allow": []string{}, "urgent": false}}},
				"channels": []any{},
			}
		}
		switch {
		case r.URL.Path == "/api/v1/admin/inbound-email" && r.Method == "PATCH":
			var b struct{ Enabled bool }
			_ = json.Unmarshal(body, &b)
			enabled = b.Enabled
			_ = json.NewEncoder(w).Encode(settings())
		case r.URL.Path == "/api/v1/admin/inbound-email":
			_ = json.NewEncoder(w).Encode(settings())
		case strings.HasPrefix(r.URL.Path, "/api/v1/admin/inbound-email/channels/"):
			var b map[string]any
			_ = json.Unmarshal(body, &b)
			name := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/inbound-email/channels/")
			addr[name] = b
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "c1", "kind": "channel", "name": name, "address": name + "@acme.agentzap.io", "alias": nil, "enabled": b["enabled"], "active": true, "policy": b["policy"]})
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"no such member"}`))
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	c := client.New(srv.URL, "", "azt_test")
	s, err := c.SetInboundEmail(ctx, true)
	if err != nil || !s.Enabled || s.Sender.Jid != "mail@acme.agentzap.io" || s.Find("member", "alice") == nil || s.Find("channel", "deploys") != nil {
		t.Fatalf("SetInboundEmail: %+v %v", s, err)
	}
	a, err := c.SetInboundAddress(ctx, "channel", "#deploys", true, client.InboundPolicy{Members: true, Allow: []string{"*@github.com"}})
	if err != nil || a.Address == nil || *a.Address != "deploys@acme.agentzap.io" || !a.Enabled || a.Policy.Allow[0] != "*@github.com" {
		t.Fatalf("SetInboundAddress: %+v %v", a, err)
	}
	// a nil allow list is sent as [] (the portal's schema wants a list)
	if _, err := c.SetInboundAddress(ctx, "channel", "ops", false, client.InboundPolicy{}); err != nil {
		t.Fatal(err)
	}
	if got := calls[len(calls)-1]; !strings.Contains(got, `"allow":[]`) || !strings.Contains(got, `"enabled":false`) {
		t.Fatalf("body: %s", got)
	}
	_, err = c.SetInboundAddress(ctx, "member", "nobody", true, client.InboundPolicy{})
	if !client.IsNotFound(err) {
		t.Fatalf("want a 404, got %v", err)
	}
	if calls[0] != `PATCH /api/v1/admin/inbound-email {"enabled":true}` {
		t.Fatalf("first call: %s", calls[0])
	}
}

// TestAccInboundEmail: the organisation's switch and the listed addresses, no drift, restoring defaults; with
// AGENTZAP_TEST_PLATFORM_TOKEN (the portal's PORTAL_MAIL_BRIDGE_TOKEN) also approving the mail sender the bridge
// enrolled, as post-only, with agentzap_device_approval.
func TestAccInboundEmail(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set")
	}
	preCheck(t)
	ctx := context.Background()
	c := testClient(t)
	org, err := c.Org_(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := suffix()
	ch := "tfmail" + n
	if err := c.CreateChannel(ctx, ch, "", true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.ArchiveChannel(ctx, ch, true) })
	members, err := c.Members(ctx)
	if err != nil || len(members) == 0 {
		t.Fatalf("members: %v", err)
	}
	var person string
	for _, m := range members {
		if m.Kind == "user" && m.Username != "admin" {
			person = m.Username
		}
	}
	if person == "" {
		t.Skip("the organisation needs a member besides admin (dev.ts add-user)")
	}
	cfg := func(body string) string {
		return header + "resource \"agentzap_inbound_email\" \"this\" {\n" + body + "\n}"
	}
	full := fmt.Sprintf(`  enabled = true
  members = {
    %[1]s = { enabled = false }
  }
  channels = {
    %[2]s = { enabled = true, allow = ["*@github.com", "alerts@pagerduty.com"], urgent = true }
  }`, person, ch)
	server := func(want func(s *client.InboundEmail) error) resource.TestCheckFunc {
		return func(*terraform.State) error {
			s, err := c.InboundEmail(ctx)
			if err != nil {
				return err
			}
			return want(s)
		}
	}
	steps := []resource.TestStep{
		{
			Config: cfg(full),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("agentzap_inbound_email.this", "enabled", "true"),
				resource.TestCheckResourceAttr("agentzap_inbound_email.this", "domain", org.Domain),
				resource.TestCheckResourceAttr("agentzap_inbound_email.this", "sender_jid", "mail@"+org.Domain),
				resource.TestCheckResourceAttr("agentzap_inbound_email.this", "channels."+ch+".address", ch+"@"+org.Domain),
				resource.TestCheckResourceAttr("agentzap_inbound_email.this", "channels."+ch+".members", "true"),
				resource.TestCheckResourceAttr("agentzap_inbound_email.this", "members."+person+".allow.#", "0"),
				server(func(s *client.InboundEmail) error {
					p, cc := s.Find("member", person), s.Find("channel", ch)
					if !s.Enabled || !s.Sender.Exists || p == nil || p.Enabled || cc == nil || !cc.Enabled || !cc.Policy.Urgent || len(cc.Policy.Allow) != 2 {
						return fmt.Errorf("server not as declared: %+v", s)
					}
					return nil
				}),
			),
		},
		{Config: cfg(full), PlanOnly: true},
		{
			// dropping an address from the config puts its defaults back (a member: on; a channel: off)
			Config: cfg("  enabled = true"),
			Check: server(func(s *client.InboundEmail) error {
				if p, cc := s.Find("member", person), s.Find("channel", ch); !p.Enabled || cc.Enabled || len(cc.Policy.Allow) != 0 {
					return fmt.Errorf("defaults not restored: %+v %+v", p, cc)
				}
				return nil
			}),
		},
		{Config: cfg("  enabled = true\n  channels = { nosuchchannel" + n + " = { enabled = true } }"), ExpectError: regexp.MustCompile(`no such channel`)},
		{ResourceName: "agentzap_inbound_email.this", ImportState: true, ImportStateId: "org", ImportStateVerify: true, ImportStateVerifyIgnore: []string{"sender_device_id", "sender_status"}, Config: cfg("  enabled = true")},
	}
	if tok := os.Getenv("AGENTZAP_TEST_PLATFORM_TOKEN"); tok != "" {
		// the bridge's part: enrol mail@ through the platform API (a pending post-only device), then approve it here
		var fp string
		steps = append(steps, resource.TestStep{
			PreConfig: func() { fp = enrolMailSender(t, org.Slug, tok) },
			Config: cfg("  enabled = true") + `
resource "agentzap_device_approval" "mail" {
  username    = "mail"
  fingerprint = local.mail_fingerprint
  role        = "post-only"
  kind        = "bot"
}
locals { mail_fingerprint = file("` + fpFile(t) + `") }
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("agentzap_device_approval.mail", "status", "approved"),
				resource.TestCheckResourceAttr("agentzap_device_approval.mail", "role", "post-only"),
				resource.TestCheckResourceAttr("agentzap_device_approval.mail", "jid", "mail@"+org.Domain),
				func(*terraform.State) error {
					if fp == "" {
						return fmt.Errorf("no fingerprint")
					}
					s, err := c.InboundEmail(ctx)
					if err != nil {
						return err
					}
					if s.Sender.Status != "approved" || s.Sender.Role == nil || *s.Sender.Role != "post-only" {
						return fmt.Errorf("mail sender: %+v", s.Sender)
					}
					return nil
				},
			),
		})
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		// destroying it turns inbound e-mail off
		CheckDestroy: func(*terraform.State) error {
			s, err := c.InboundEmail(ctx)
			if err != nil {
				return err
			}
			if s.Enabled {
				return fmt.Errorf("inbound e-mail should be off after destroy")
			}
			return nil
		},
		Steps: steps,
	})
}

var fpPath string

// fpFile is where enrolMailSender writes the device's fingerprint (the config reads it with file(), as an operator
// would paste the fingerprint the bridge reports)
func fpFile(t *testing.T) string {
	if fpPath == "" {
		fpPath = t.TempDir() + "/mail.fingerprint"
		_ = os.WriteFile(fpPath, []byte("pending"), 0o600)
	}
	return fpPath
}

func enrolMailSender(t *testing.T, slug, token string) string {
	pub, _, _ := mldsa87.GenerateKey(rand.Reader)
	sigPub := base64.StdEncoding.EncodeToString(pub.Bytes())
	body, _ := json.Marshal(map[string]string{"name": "tf-mail-bridge", "sigPub": sigPub})
	req, _ := http.NewRequest("POST", strings.TrimRight(os.Getenv("AGENTZAP_PORTAL"), "/")+"/api/platform/mail/orgs/"+slug+"/enrol", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 201 {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("enrolling the mail sender: %d %s", res.StatusCode, b)
	}
	fp, _ := client.Fingerprint(sigPub)
	if err := os.WriteFile(fpFile(t), []byte(fp), 0o600); err != nil {
		t.Fatal(err)
	}
	return fp
}
