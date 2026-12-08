package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/LoopRight/terraform-provider-agentzap/internal/client"
)

// Acceptance tests (TF_ACC=1) run against a portal with this code:
//   AGENTZAP_PORTAL=http://127.0.0.1:3193 AGENTZAP_API_TOKEN=azt_… AGENTZAP_ORG_KEY="$(cat …orgkey.json)"
// The dev tool makes the organisation, key and token: apps/portal `tsx src/dev.ts create-org …` and `… api-token …`.

var factories = map[string]func() (tfprotov6.ProviderServer, error){
	"agentzap": providerserver.NewProtocol6WithError(New("test")()),
}

// header names the provider's source; without it OpenTofu assumes hashicorp/agentzap
const header = `
terraform {
  required_providers {
    agentzap = { source = "loopright/agentzap" }
  }
}
`

func preCheck(t *testing.T) {
	for _, k := range []string{"AGENTZAP_PORTAL", "AGENTZAP_API_TOKEN", "AGENTZAP_ORG_KEY"} {
		if os.Getenv(k) == "" {
			t.Fatalf("%s must be set for acceptance tests", k)
		}
	}
}

func testClient(t *testing.T) *client.Client {
	c := client.New(os.Getenv("AGENTZAP_PORTAL"), "", os.Getenv("AGENTZAP_API_TOKEN"))
	return c
}

func suffix() string { return fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000) }

// registerDevice registers a device for a bot with its password, the way `agentzap login --bot` does, and returns
// its ID and key fingerprint.
func registerDevice(t *testing.T, org, username, password, name string) (string, string) {
	pub, _, _ := mldsa87.GenerateKey(rand.Reader)
	sigPub := base64.StdEncoding.EncodeToString(pub.Bytes())
	body, _ := json.Marshal(map[string]string{"org": org, "username": username, "password": password, "name": name, "sigPub": sigPub})
	res, err := http.Post(strings.TrimRight(os.Getenv("AGENTZAP_PORTAL"), "/")+"/api/v1/devices", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var r struct {
		DeviceID string `json:"deviceId"`
		Error    string `json:"error"`
	}
	_ = json.NewDecoder(res.Body).Decode(&r)
	if res.StatusCode != 201 {
		t.Fatalf("registering a device: %d %s", res.StatusCode, r.Error)
	}
	fp, _ := client.Fingerprint(sigPub)
	return r.DeviceID, fp
}

func deviceStatus(t *testing.T, id string) string {
	d, err := testClient(t).Device(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if d == nil {
		return "missing"
	}
	return d.Status
}

func TestAccDeviceApproval(t *testing.T) {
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
	bot := "tfbot" + suffix()
	b, err := c.CreateBot(ctx, bot, "Terraform test bot")
	if err != nil {
		t.Fatal(err)
	}
	declared, fp := registerDevice(t, org.Slug, bot, b.Password, "declared")
	other, _ := registerDevice(t, org.Slug, bot, b.Password, "not-declared")
	t.Cleanup(func() { _ = c.RemoveMember(ctx, bot) })

	cfg := header + fmt.Sprintf(`
resource "agentzap_device_approval" "ci" {
  username    = %q
  fingerprint = %q
  kind        = "bot"
}
data "agentzap_devices" "pending" {
  status   = "pending"
  username = %q
  depends_on = [agentzap_device_approval.ci]
}
`, bot, strings.ReplaceAll(fp, " ", ""), bot)

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy: func(*terraform.State) error {
			if s := deviceStatus(t, declared); s != "revoked" {
				return fmt.Errorf("destroying the approval should revoke the device, it is %s", s)
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				// a fingerprint nobody registered is refused with an explanation
				Config: header + fmt.Sprintf(`
resource "agentzap_device_approval" "x" {
  username    = %q
  fingerprint = "0000 0000 0000 0000 0000 0000 0000 0000"
}`, bot),
				ExpectError: regexp.MustCompile(`No such device yet`),
			},
			{
				// a member device is never approved as post-only by accident
				Config: header + fmt.Sprintf(`
resource "agentzap_device_approval" "x" {
  username    = %q
  fingerprint = %q
  role        = "post-only"
}`, bot, fp),
				ExpectError: regexp.MustCompile(`Device role does not match`),
			},
			{
				Config: header + fmt.Sprintf(`
resource "agentzap_device_approval" "x" {
  username    = %q
  fingerprint = %q
  role        = "reader"
}`, bot, fp),
				ExpectError: regexp.MustCompile(`Invalid role`),
			},
			{
				// the kind is signed: a bot's device is never approved as a person's (kind defaults to user)
				Config: header + fmt.Sprintf(`
resource "agentzap_device_approval" "x" {
  username    = %q
  fingerprint = %q
}`, bot, fp),
				ExpectError: regexp.MustCompile(`Device kind does not match`),
			},
			{
				Config: cfg,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("agentzap_device_approval.ci", "id", declared),
					resource.TestCheckResourceAttr("agentzap_device_approval.ci", "status", "approved"),
					resource.TestCheckResourceAttr("agentzap_device_approval.ci", "name", "declared"),
					resource.TestCheckResourceAttr("agentzap_device_approval.ci", "jid", bot+"@"+org.Domain),
					resource.TestCheckResourceAttr("agentzap_device_approval.ci", "role", "member"),
					resource.TestCheckResourceAttr("agentzap_device_approval.ci", "kind", "bot"),
					// only the declared device is approved
					resource.TestCheckResourceAttr("data.agentzap_devices.pending", "devices.#", "1"),
					resource.TestCheckResourceAttr("data.agentzap_devices.pending", "devices.0.id", other),
					resource.TestCheckResourceAttr("data.agentzap_devices.pending", "devices.0.role", "member"),
					func(*terraform.State) error {
						if s := deviceStatus(t, declared); s != "approved" {
							return fmt.Errorf("declared device is %s", s)
						}
						if s := deviceStatus(t, other); s != "pending" {
							return fmt.Errorf("undeclared device must stay pending, it is %s", s)
						}
						return nil
					},
				),
			},
			// no drift on a second plan (fingerprint written without spaces)
			{Config: cfg, PlanOnly: true},
			{
				ResourceName:            "agentzap_device_approval.ci",
				ImportState:             true,
				ImportStateId:           declared,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"fingerprint"},
				Config:                  cfg,
			},
		},
	})
}

func TestAccDeviceApprovalNeedsTheRightOrgKey(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set")
	}
	preCheck(t)
	ctx := context.Background()
	c := testClient(t)
	org, _ := c.Org_(ctx)
	bot := "tfkey" + suffix()
	b, err := c.CreateBot(ctx, bot, "")
	if err != nil {
		t.Fatal(err)
	}
	id, fp := registerDevice(t, org.Slug, bot, b.Password, "box")
	t.Cleanup(func() { _ = c.RemoveMember(ctx, bot) })
	// a well-formed org key file with fresh keys: not the organisation's
	var seed [mldsa87.SeedSize]byte
	_, _ = rand.Read(seed[:])
	_, slhPriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_256s)
	if err != nil {
		t.Fatal(err)
	}
	slhRaw, _ := slhPriv.MarshalBinary()
	wrong, _ := json.Marshal(map[string]any{"type": "agentzap-org-key", "v": 3, "org": org.Slug,
		"mldsaSeed": base64.StdEncoding.EncodeToString(seed[:]), "slhPriv": base64.StdEncoding.EncodeToString(slhRaw)})
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{{
			Config: header + fmt.Sprintf(`
provider "agentzap" { org_key = %q }
resource "agentzap_device_approval" "x" {
  username    = %q
  fingerprint = %q
  kind        = "bot"
}`, string(wrong), bot, fp),
			ExpectError: regexp.MustCompile(`is not .*current org key`),
		}},
	})
	if s := deviceStatus(t, id); s != "pending" {
		t.Fatalf("a wrong key must approve nothing; device is %s", s)
	}
}

// Adopting an existing member by e-mail, then role and GitHub login as declared, then removal. Invitations go
// through Keycloak (the portal's Keycloak e2e test covers them); the dev tool's organisations have no Keycloak
// organisation, so this uses a member made with `dev.ts add-user <slug> <name> <pw> --email <e-mail>`.
func TestAccMemberAdopt(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set")
	}
	preCheck(t)
	email := os.Getenv("AGENTZAP_TEST_MEMBER_EMAIL")
	if email == "" {
		t.Skip("AGENTZAP_TEST_MEMBER_EMAIL not set")
	}
	ctx := context.Background()
	c := testClient(t)
	cfg := func(admin bool, gh string) string {
		return header + fmt.Sprintf(`
resource "agentzap_member" "m" {
  email        = %q
  admin        = %t
  github_login = %q
}`, email, admin, gh)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy: func(*terraform.State) error {
			if m, _ := c.MemberByEmail(ctx, email); m != nil {
				return fmt.Errorf("destroying the member should remove them")
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg(true, "tf-gh"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("agentzap_member.m", "status", "member"),
					resource.TestCheckResourceAttrSet("agentzap_member.m", "username"),
					func(*terraform.State) error {
						m, err := c.MemberByEmail(ctx, email)
						if err != nil || m == nil || !m.IsAdmin || strPtr(m.GithubLogin) != "tf-gh" {
							return fmt.Errorf("member not as declared: %+v %v", m, err)
						}
						return nil
					},
				),
			},
			{Config: cfg(true, "tf-gh"), PlanOnly: true},
			{
				Config: cfg(false, "tf-gh2"),
				Check: func(*terraform.State) error {
					m, _ := c.MemberByEmail(ctx, email)
					if m == nil || m.IsAdmin || strPtr(m.GithubLogin) != "tf-gh2" {
						return fmt.Errorf("update not applied: %+v", m)
					}
					return nil
				},
			},
			{ResourceName: "agentzap_member.m", ImportState: true, ImportStateId: email, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"first_name", "last_name"}, Config: cfg(false, "tf-gh2")},
		},
	})
}

func TestAccOrgSettingsRetention(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set")
	}
	preCheck(t)
	ctx := context.Background()
	c := testClient(t)
	cfg := func(body string) string { return header + "resource \"agentzap_org_settings\" \"this\" {\n" + body + "\n}" }
	want := func(days *int64, local bool) resource.TestCheckFunc {
		return func(*terraform.State) error {
			r, err := c.Retention(ctx)
			if err != nil {
				return err
			}
			if (days == nil) != (r.MessageRetentionDays == nil) || (days != nil && *days != *r.MessageRetentionDays) || r.LocalRetention != local {
				return fmt.Errorf("server has days %v local %v, want days %v local %v", r.MessageRetentionDays, r.LocalRetention, days, local)
			}
			return nil
		}
	}
	d30, d90 := int64(30), int64(90)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		// destroying the settings restores the defaults
		CheckDestroy: func(s *terraform.State) error { return want(&d90, false)(s) },
		Steps: []resource.TestStep{
			{
				Config: cfg("  message_retention_days = 30\n  local_retention = true"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("agentzap_org_settings.this", "message_retention_days", "30"),
					resource.TestCheckResourceAttr("agentzap_org_settings.this", "keep_messages_forever", "false"),
					want(&d30, true),
				),
			},
			{Config: cfg("  message_retention_days = 30\n  local_retention = true"), PlanOnly: true},
			{Config: cfg("  keep_messages_forever = true"), Check: want(nil, false)},
			{Config: cfg("  message_retention_days = 5"), ExpectError: regexp.MustCompile(`between 7 and 3650`)},
			{Config: cfg("  message_retention_days = 30"), Check: want(&d30, false)},
			{ResourceName: "agentzap_org_settings.this", ImportState: true, ImportStateId: "org", ImportStateVerify: true, Config: cfg("  message_retention_days = 30")},
		},
	})
}

func TestAccOrgAsCode(t *testing.T) {
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC not set")
	}
	preCheck(t)
	ctx := context.Background()
	c := testClient(t)
	n := suffix()
	ch, bot := "tfch"+n, "tfbot"+n
	cfg := func(topic string, public bool) string {
		return header + fmt.Sprintf(`
data "agentzap_org" "this" {}

resource "agentzap_bot" "notifier" {
  username     = %[2]q
  display_name = "Notifier"
}

resource "agentzap_channel" "ops" {
  name      = %[1]q
  topic     = %[4]q
  is_public = %[5]t
}

resource "agentzap_channel_member" "notifier" {
  channel  = agentzap_channel.ops.name
  username = agentzap_bot.notifier.username
}

resource "agentzap_channel_repo" "api" {
  channel = agentzap_channel.ops.name
  repo    = "Acme/API-%[6]s"
}

data "agentzap_channels" "all" {
  depends_on = [agentzap_channel_member.notifier, agentzap_channel_repo.api]
}
`, ch, bot, "", topic, public, n)
	}
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: factories,
		CheckDestroy: func(*terraform.State) error {
			got, err := c.Channel(ctx, ch)
			if err != nil {
				return err
			}
			if !got.Archived {
				return fmt.Errorf("destroying a channel should archive it")
			}
			if m, _ := c.MemberByUsername(ctx, bot); m != nil {
				return fmt.Errorf("the bot should be gone")
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: cfg("Operations", false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("data.agentzap_org.this", "org_key_fingerprint"),
					resource.TestCheckResourceAttrSet("agentzap_bot.notifier", "password"),
					resource.TestCheckResourceAttr("agentzap_channel.ops", "is_public", "false"),
					resource.TestCheckResourceAttr("agentzap_channel_repo.api", "id", ch+"/acme/api-"+n),
					func(*terraform.State) error {
						got, err := c.Channel(ctx, ch)
						if err != nil {
							return err
						}
						if got.Topic != "Operations" || got.IsPublic || !strings.Contains(strings.Join(got.Members, ","), bot) || len(got.Repos) != 1 || got.Repos[0] != "acme/api-"+n {
							return fmt.Errorf("channel not as declared: %+v", got)
						}
						return nil
					},
				),
			},
			{Config: cfg("Operations", false), PlanOnly: true},
			{
				// in-place update of topic and visibility
				Config: cfg("Ops and deploys", true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("agentzap_channel.ops", "topic", "Ops and deploys"),
					func(*terraform.State) error {
						got, _ := c.Channel(ctx, ch)
						if got.Topic != "Ops and deploys" || !got.IsPublic {
							return fmt.Errorf("update not applied: %+v", got)
						}
						return nil
					},
				),
			},
			{ResourceName: "agentzap_channel.ops", ImportState: true, ImportStateId: ch, ImportStateVerify: true, Config: cfg("Ops and deploys", true)},
			{ResourceName: "agentzap_channel_repo.api", ImportState: true, ImportStateId: ch + "/acme/api-" + n, Config: cfg("Ops and deploys", true), ImportStateVerify: true, ImportStateVerifyIgnore: []string{"repo"}},
			{ResourceName: "agentzap_bot.notifier", ImportState: true, ImportStateId: bot, Config: cfg("Ops and deploys", true), ImportStateVerify: true, ImportStateVerifyIgnore: []string{"password"}},
		},
	})
}
