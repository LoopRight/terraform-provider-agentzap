package provider

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/terraform-provider-agentzap/internal/client"
)

// agentzap_device_approval: "this person's machine with this key fingerprint is approved". The provider finds the
// pending device, checks the fingerprint itself (from the device's public key, not the portal's word), signs the
// attestation with the org key locally and sends the signature. Destroying the resource revokes the device.
type deviceApprovalResource struct{ c *client.Client }

type deviceApprovalModel struct {
	ID          types.String `tfsdk:"id"`
	Username    types.String `tfsdk:"username"`
	Fingerprint types.String `tfsdk:"fingerprint"`
	DeviceID    types.String `tfsdk:"device_id"`
	Name        types.String `tfsdk:"name"`
	Jid         types.String `tfsdk:"jid"`
	Status      types.String `tfsdk:"status"`
	Role        types.String `tfsdk:"role"`
	Kind        types.String `tfsdk:"kind"`
}

func NewDeviceApprovalResource() resource.Resource { return &deviceApprovalResource{} }

func (r *deviceApprovalResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_device_approval"
}

func (r *deviceApprovalResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *deviceApprovalResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Approves a person's (or bot's) device, identified by its key fingerprint: what `agentzap login` " +
			"prints and the Devices page shows. The provider signs the approval locally with the org key or, better, a " +
			"signing key (a sub-key the org key certified; `org_key`, `AGENTZAP_SIGNING_KEY` or `AGENTZAP_ORG_KEY`); " +
			"devices whose fingerprint is not declared are never approved. Destroying the resource **revokes** the device.\n\n" +
			"The device must have registered first (the person ran the one-line install). Until then `apply` fails with a " +
			"message saying so, which is the point: a reviewed change in git approves exactly the machine with that key.\n\n" +
			"`role` is part of what the org key signs. A `post-only` device (a write-only sealed sender such as the " +
			"inbound-mail bridge) may post sealed messages, but clients refuse to add it to any MLS group, so it can never " +
			"read a channel. The role must match the one the device requested when it registered: `apply` fails otherwise.\n\n" +
			"`kind` (`user` or `bot`) is signed too: every client labels a bot's messages as a bot's, so it comes from this " +
			"configuration, never from the portal; `apply` fails if the portal lists the device's owner as the other kind.\n\n" +
			"With a signing key, `apply` fails if its certificate expired (renew it with the root key), was revoked, or its " +
			"scope doesn't allow the device's role and kind (person or bot).",
		Attributes: map[string]schema.Attribute{
			"id":          schema.StringAttribute{Computed: true, MarkdownDescription: "The device ID.", PlanModifiers: keep},
			"username":    schema.StringAttribute{Required: true, MarkdownDescription: "Owner's username (the part before @ in their agent-zap address).", PlanModifiers: replace},
			"fingerprint": schema.StringAttribute{Required: true, MarkdownDescription: "The device key fingerprint, e.g. `4782 2f06 ab1d a62f 1d3d 1714 2290 0ecb` (spaces optional).", PlanModifiers: replace},
			"device_id": schema.StringAttribute{
				Optional: true, Computed: true,
				MarkdownDescription: "Pin a specific device ID. Normally left out: the fingerprint identifies the device.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplaceIfConfigured(), stringplanmodifier.UseStateForUnknown()},
			},
			"name":   schema.StringAttribute{Computed: true, MarkdownDescription: "The device's name (usually the host name).", PlanModifiers: keep},
			"jid":    schema.StringAttribute{Computed: true, MarkdownDescription: "The owner's agent-zap address.", PlanModifiers: keep},
			"status": schema.StringAttribute{Computed: true, MarkdownDescription: "`approved` while the resource exists."},
			"role": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString(client.RoleMember),
				MarkdownDescription: "`member` (default: a regular person's or agent's device, which joins channels) or `post-only` " +
					"(a write-only sealed sender such as the inbound-mail bridge: it may post sealed messages but is never added to " +
					"an MLS group). Covered by the org signature, and must equal the role the device requested at registration. " +
					"Changing it replaces (revokes and re-approves) the device.",
				PlanModifiers: replace,
			},
			"kind": schema.StringAttribute{
				Optional: true, Computed: true, Default: stringdefault.StaticString(client.KindUser),
				MarkdownDescription: "`user` (default: a person's device) or `bot` (a bot's device, e.g. CI or the inbound-mail bridge). " +
					"Covered by the org signature (clients label a bot's messages), and must equal the kind of the owner on the " +
					"portal: `apply` fails otherwise. Changing it replaces (revokes and re-approves) the device.",
				PlanModifiers: replace,
			},
		},
	}
}

// candidate finds the declared device: owner and fingerprint match (the fingerprint recomputed from its key).
func (r *deviceApprovalResource) candidate(ctx context.Context, username, fp, deviceID string) (*client.Device, error) {
	devs, err := r.c.Devices(ctx, "")
	if err != nil {
		return nil, err
	}
	var found *client.Device
	for i := range devs {
		d := &devs[i]
		if d.Username != username || d.Status == "revoked" || (deviceID != "" && d.ID != deviceID) {
			continue
		}
		got, err := client.Fingerprint(d.SigPub)
		if err != nil || got != fp {
			continue
		}
		if found == nil || d.Status == "approved" {
			found = d
		}
	}
	return found, nil
}

func (r *deviceApprovalResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m deviceApprovalModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	fp, err := client.NormalizeFingerprint(m.Fingerprint.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("fingerprint"), "Invalid fingerprint", err.Error())
		return
	}
	username := m.Username.ValueString()
	d, err := r.candidate(ctx, username, fp, m.DeviceID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Listing devices failed", err.Error())
		return
	}
	if d == nil {
		resp.Diagnostics.AddError("No such device yet",
			fmt.Sprintf("%s has no registered device with fingerprint %s. They register it by running the one-line install (or `agentzap login`), which prints the fingerprint; then apply again.", username, fp))
		return
	}
	role := m.Role.ValueString()
	if role == "" {
		role = client.RoleMember
	}
	if err := client.ValidateRole(role); err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("role"), "Invalid role", err.Error())
		return
	}
	if got := d.RoleOrMember(); got != role {
		resp.Diagnostics.AddAttributeError(path.Root("role"), "Device role does not match",
			roleMismatch(username, d, got, role))
		return
	}
	kind := m.Kind.ValueString()
	if kind == "" {
		kind = client.KindUser
	}
	if kind != client.KindUser && kind != client.KindBot {
		resp.Diagnostics.AddAttributeError(path.Root("kind"), "Invalid kind", fmt.Sprintf("kind must be %q or %q, got %q", client.KindUser, client.KindBot, kind))
		return
	}
	// the kind is signed: it comes from this configuration; the portal's report must agree (it is not trusted to say)
	if got := kindOf(d); got != kind {
		resp.Diagnostics.AddAttributeError(path.Root("kind"), "Device kind does not match",
			fmt.Sprintf("Device %s of %s belongs to a %s on the portal, but this resource declares kind = %q. The kind is part of the org signature (clients label a bot's messages), so the provider only signs the kind declared here, and only if the portal agrees.", d.ID, username, got, kind))
		return
	}
	if d.Status != "approved" {
		if err := r.approve(ctx, d, username, role, kind); err != nil {
			resp.Diagnostics.AddError("Approving the device failed", err.Error())
			return
		}
		d.Status = "approved"
	}
	m.ID, m.DeviceID, m.Name, m.Jid, m.Status = types.StringValue(d.ID), types.StringValue(d.ID), types.StringValue(d.Name), types.StringValue(d.Jid), types.StringValue(d.Status)
	m.Role = types.StringValue(role)
	m.Kind = types.StringValue(kind)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// roleMismatch explains why a device whose requested role differs from the declared one is not approved: the role is
// signed, so approving a regular agent as post-only (or a sealed sender as a member) must be a deliberate change.
func roleMismatch(username string, d *client.Device, got, want string) string {
	what := "requested"
	if d.Status == "approved" {
		what = "is approved with"
	}
	msg := fmt.Sprintf("Device %s of %s %s role %q, but this resource declares role = %q. The role is part of the org signature, so the provider only approves a device with the role it registered with.", d.ID, username, what, got, want)
	if got == client.RolePostOnly {
		return msg + " A post-only device is a write-only sealed sender (such as the inbound-mail bridge): declare role = \"post-only\" for it."
	}
	return msg + " A regular person's or agent's device registers as a member and must not be approved as post-only (it could then never join a channel): remove role or set it to \"member\", or check that the fingerprint is the sealed sender's."
}

// kindOf is the kind the portal reports for a device's owner ("user" when it says nothing).
func kindOf(d *client.Device) string {
	if d.Kind == "" {
		return client.KindUser
	}
	return d.Kind
}

// approve checks that the key is this organisation's (the root key itself, or a signing key the root certified, still
// valid, not revoked and allowed to approve this role and kind) and that the device belongs to `username` in it, then
// signs the attestation (bare JID, device ID, device key, role, the declared kind; with a signing key also its id) and
// sends the signatures.
func (r *deviceApprovalResource) approve(ctx context.Context, d *client.Device, username, role, kind string) error {
	key := r.c.Key
	if key == nil {
		return fmt.Errorf("approving devices needs the org key or a signing key: set org_key, AGENTZAP_SIGNING_KEY or AGENTZAP_ORG_KEY (a key file from the web app's Organisation key page)")
	}
	org, err := r.c.Org_(ctx)
	if err != nil {
		return err
	}
	if d.Jid != username+"@"+org.Domain {
		return fmt.Errorf("device %s is registered to %s, not %s@%s", d.ID, d.Jid, username, org.Domain)
	}
	if key.Root != nil {
		if m, s := key.Root.PublicB64(); org.OrgPub == nil || org.OrgPub.Mldsa != m || org.OrgPub.Slh != s {
			return fmt.Errorf("the configured org key (fingerprint %s) is not %s's current org key (%s)", key.Root.Fingerprint(), org.Slug, strPtr(org.OrgKeyFingerprint))
		}
		orgSig, orgSigSlh, err := key.Root.SignDevice(d.Jid, d.ID, d.SigPub, role, kind)
		if err != nil {
			return err
		}
		return r.c.ApproveDevice(ctx, d.ID, orgSig, orgSigSlh, role, "")
	}
	sk := key.Signing
	if org.OrgPub == nil {
		return fmt.Errorf("%s has no org key yet", org.Slug)
	}
	root, err := client.RootPublicFromB64(org.OrgPub.Mldsa, org.OrgPub.Slh)
	if err != nil {
		return err
	}
	if sk.Domain != org.Domain {
		return fmt.Errorf("the configured %s belongs to %s, not %s", key.Describe(), sk.Domain, org.Domain)
	}
	// the file's certificate must be the root's; a renewal or a revocation the portal lists is taken into account
	// (verified against the root too: the portal is not trusted)
	set := client.NewSigningKeySet(org.Domain, root)
	if err := set.AddCertificate(&sk.Cert); err != nil {
		return fmt.Errorf("the configured %s is not certified by %s's current org key (%s): %v", key.Describe(), org.Slug, strPtr(org.OrgKeyFingerprint), err)
	}
	if listed, err := r.c.SigningKeys(ctx); err == nil {
		for i := range listed.SigningKeys {
			if c := &listed.SigningKeys[i].Certificate; c.ID == sk.ID {
				_ = set.AddCertificate(c)
			}
		}
		for i := range listed.Revocations {
			_ = set.AddRevocation(&listed.Revocations[i])
		}
	} else if !client.IsNotFound(err) {
		return fmt.Errorf("listing signing keys: %w", err)
	}
	if set.Revoked(sk.ID) {
		return fmt.Errorf("the configured %s was revoked; create a new signing key with the root key", key.Describe())
	}
	if err := sk.UseCertificate(root, set.Certificate(sk.ID)); err != nil {
		return err
	}
	orgSig, orgSigSlh, signer, err := sk.SignDevice(d.Jid, d.ID, d.SigPub, role, kind, time.Now())
	if err != nil {
		return err
	}
	return r.c.ApproveDevice(ctx, d.ID, orgSig, orgSigSlh, role, signer)
}

func (r *deviceApprovalResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m deviceApprovalModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	d, err := r.c.Device(ctx, m.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Reading the device failed", err.Error())
		return
	}
	// revoked or gone (e.g. revoked in the web app): no longer approved, so plan a new approval
	if d == nil || d.Status == "revoked" {
		resp.State.RemoveResource(ctx)
		return
	}
	m.Username, m.Name, m.Jid, m.Status, m.DeviceID = types.StringValue(d.Username), types.StringValue(d.Name), types.StringValue(d.Jid), types.StringValue(d.Status), types.StringValue(d.ID)
	m.Role = types.StringValue(d.RoleOrMember())
	m.Kind = types.StringValue(kindOf(d))
	if fp, err := client.Fingerprint(d.SigPub); err == nil {
		if cur, err := client.NormalizeFingerprint(m.Fingerprint.ValueString()); err != nil || cur != fp {
			m.Fingerprint = types.StringValue(fp)
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *deviceApprovalResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	// every user-set attribute forces replacement; nothing to update in place
	var m deviceApprovalModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *deviceApprovalResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m deviceApprovalModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.RevokeDevice(ctx, m.ID.ValueString()); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Revoking the device failed", err.Error())
	}
}

// ImportState: `tofu import agentzap_device_approval.x <device id>` adopts an approved device.
func (r *deviceApprovalResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	d, err := r.c.Device(ctx, strings.TrimSpace(req.ID))
	if err != nil {
		resp.Diagnostics.AddError("Reading the device failed", err.Error())
		return
	}
	if d == nil {
		resp.Diagnostics.AddError("No such device", req.ID)
		return
	}
	if d.Status != "approved" {
		resp.Diagnostics.AddError("Not approved", fmt.Sprintf("device %s is %s; declare it and apply to approve it instead of importing", d.ID, d.Status))
		return
	}
	fp, _ := client.Fingerprint(d.SigPub)
	resp.Diagnostics.Append(resp.State.Set(ctx, &deviceApprovalModel{
		ID: types.StringValue(d.ID), Username: types.StringValue(d.Username), Fingerprint: types.StringValue(fp), DeviceID: types.StringValue(d.ID),
		Name: types.StringValue(d.Name), Jid: types.StringValue(d.Jid), Status: types.StringValue(d.Status), Role: types.StringValue(d.RoleOrMember()),
		Kind: types.StringValue(kindOf(d)),
	})...)
}

// ValidateConfig rejects unknown roles and kinds at plan time.
func (r *deviceApprovalResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var kind types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("kind"), &kind)...)
	if !kind.IsNull() && !kind.IsUnknown() && kind.ValueString() != client.KindUser && kind.ValueString() != client.KindBot {
		resp.Diagnostics.AddAttributeError(path.Root("kind"), "Invalid kind", fmt.Sprintf("kind must be %q or %q, got %q", client.KindUser, client.KindBot, kind.ValueString()))
	}
	var role types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("role"), &role)...)
	if resp.Diagnostics.HasError() || role.IsNull() || role.IsUnknown() {
		return
	}
	if err := client.ValidateRole(role.ValueString()); err != nil || role.ValueString() == "" {
		resp.Diagnostics.AddAttributeError(path.Root("role"), "Invalid role", fmt.Sprintf("role must be %q or %q, got %q", client.RoleMember, client.RolePostOnly, role.ValueString()))
	}
}

var (
	_ resource.ResourceWithConfigure      = &deviceApprovalResource{}
	_ resource.ResourceWithImportState    = &deviceApprovalResource{}
	_ resource.ResourceWithValidateConfig = &deviceApprovalResource{}
)
