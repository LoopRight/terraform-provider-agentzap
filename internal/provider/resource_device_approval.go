package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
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
			"prints and the Devices page shows. The provider signs the approval with the org key (`org_key`) locally; " +
			"devices whose fingerprint is not declared are never approved. Destroying the resource **revokes** the device.\n\n" +
			"The device must have registered first (the person ran the one-line install). Until then `apply` fails with a " +
			"message saying so, which is the point: a reviewed change in git approves exactly the machine with that key.",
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
	if d.Status != "approved" {
		if err := r.approve(ctx, d, username); err != nil {
			resp.Diagnostics.AddError("Approving the device failed", err.Error())
			return
		}
		d.Status = "approved"
	}
	m.ID, m.DeviceID, m.Name, m.Jid, m.Status = types.StringValue(d.ID), types.StringValue(d.ID), types.StringValue(d.Name), types.StringValue(d.Jid), types.StringValue(d.Status)
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// approve checks that the org key is this organisation's and that the device belongs to `username` in it, then
// signs the attestation (bare JID, device ID, device key) and sends the signature.
func (r *deviceApprovalResource) approve(ctx context.Context, d *client.Device, username string) error {
	if r.c.OrgKey == nil {
		return fmt.Errorf("approving devices needs the org signing key: set org_key or AGENTZAP_ORG_KEY (the key file from the web app's Org key page)")
	}
	org, err := r.c.Org_(ctx)
	if err != nil {
		return err
	}
	if org.OrgPub == nil || *org.OrgPub != r.c.OrgKey.PublicKeyB64() {
		fp, _ := client.Fingerprint(r.c.OrgKey.PublicKeyB64())
		return fmt.Errorf("the configured org key (fingerprint %s) is not %s's current org key (%s)", fp, org.Slug, strPtr(org.OrgKeyFingerprint))
	}
	if d.Jid != username+"@"+org.Domain {
		return fmt.Errorf("device %s is registered to %s, not %s@%s", d.ID, d.Jid, username, org.Domain)
	}
	// hybrid (post-quantum) org: approve with all three signatures when the device has its ML-DSA-87 key
	if org.OrgPqPub != nil {
		if !r.c.OrgKey.HasPq() {
			if org.RequirePq {
				return fmt.Errorf("%s requires post-quantum approvals: configure the upgraded org key file (with its post-quantum part)", org.Slug)
			}
		} else {
			if m, s := r.c.OrgKey.PqPublicB64(); m != org.OrgPqPub.Mldsa || s != org.OrgPqPub.Slh {
				return fmt.Errorf("the configured org key's post-quantum part is not %s's current one (%s)", org.Slug, strPtr(org.OrgKeyFingerprint))
			}
			if d.SigPubPq == nil || *d.SigPubPq == "" {
				if org.RequirePq {
					return fmt.Errorf("device %s has no post-quantum key yet (its client needs updating) and %s requires post-quantum", d.ID, org.Slug)
				}
			} else {
				ed, pq, slh, err := r.c.OrgKey.SignDeviceV2(d.Jid, d.ID, d.SigPub, *d.SigPubPq)
				if err != nil {
					return err
				}
				return r.c.ApproveDeviceV2(ctx, d.ID, ed, pq, slh)
			}
		}
	}
	return r.c.ApproveDevice(ctx, d.ID, r.c.OrgKey.SignDevice(d.Jid, d.ID, d.SigPub))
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
		Name: types.StringValue(d.Name), Jid: types.StringValue(d.Jid), Status: types.StringValue(d.Status),
	})...)
}

var (
	_ resource.ResourceWithConfigure   = &deviceApprovalResource{}
	_ resource.ResourceWithImportState = &deviceApprovalResource{}
)
