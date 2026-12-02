package provider

import (
	"context"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/agent-zap/terraform-provider-agentzap/internal/client"
)

// agentzap_member: a person in the organisation, by e-mail. Creating it sends the invitation (Keycloak e-mails
// it); once they join, the role and GitHub login are kept as declared. Destroying it removes them.
type memberResource struct{ c *client.Client }

type memberModel struct {
	ID          types.String `tfsdk:"id"`
	Email       types.String `tfsdk:"email"`
	Admin       types.Bool   `tfsdk:"admin"`
	GithubLogin types.String `tfsdk:"github_login"`
	FirstName   types.String `tfsdk:"first_name"`
	LastName    types.String `tfsdk:"last_name"`
	Username    types.String `tfsdk:"username"`
	Status      types.String `tfsdk:"status"`
}

func NewMemberResource() resource.Resource { return &memberResource{} }

func (r *memberResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_member"
}

func (r *memberResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *memberResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "A person in the organisation, by e-mail. Creating it invites them (they get an e-mail and choose " +
			"their own password); someone who is already a member is adopted. `status` is `invited` until they join; the " +
			"GitHub login is applied once they have. Destroying it removes the member (an unanswered invitation simply expires).",
		Attributes: map[string]schema.Attribute{
			"id":    schema.StringAttribute{Computed: true, MarkdownDescription: "The e-mail address, lower case.", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"email": schema.StringAttribute{Required: true, MarkdownDescription: "E-mail address.", PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"admin": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false), MarkdownDescription: "Organisation admin. Default `false`."},
			"github_login": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "GitHub login: CI failures on their pull requests go straight to their agent.",
			},
			"first_name": schema.StringAttribute{Optional: true, MarkdownDescription: "For the invitation only."},
			"last_name":  schema.StringAttribute{Optional: true, MarkdownDescription: "For the invitation only."},
			"username":   schema.StringAttribute{Computed: true, MarkdownDescription: "Their username once they joined."},
			"status":     schema.StringAttribute{Computed: true, MarkdownDescription: "`invited` or `member`."},
		},
	}
}

func lower(s types.String) string { return strings.ToLower(strings.TrimSpace(s.ValueString())) }

// apply sets role and GitHub login on a member as declared.
func (r *memberResource) apply(ctx context.Context, mem *client.Member, m *memberModel) error {
	u := client.MemberUpdate{}
	if mem.IsAdmin != m.Admin.ValueBool() {
		v := m.Admin.ValueBool()
		u.Admin = &v
	}
	want := m.GithubLogin.ValueString()
	if want != strPtr(mem.GithubLogin) {
		u.GithubLogin = &want
	}
	if u.Admin == nil && u.GithubLogin == nil {
		return nil
	}
	return r.c.UpdateMember(ctx, mem.Username, u)
}

func (r *memberResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m memberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	email := lower(m.Email)
	mem, err := r.c.MemberByEmail(ctx, email)
	if err != nil {
		resp.Diagnostics.AddError("Listing members failed", err.Error())
		return
	}
	m.ID = types.StringValue(email)
	if mem != nil {
		if err := r.apply(ctx, mem, &m); err != nil {
			resp.Diagnostics.AddError("Updating the member failed", err.Error())
			return
		}
		m.Username, m.Status = types.StringValue(mem.Username), types.StringValue("member")
	} else {
		if err := r.c.Invite(ctx, email, m.Admin.ValueBool(), m.FirstName.ValueString(), m.LastName.ValueString()); err != nil {
			resp.Diagnostics.AddError("Inviting failed", err.Error())
			return
		}
		m.Username, m.Status = types.StringNull(), types.StringValue("invited")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *memberResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m memberModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	email := lower(m.Email)
	if email == "" {
		email = m.ID.ValueString()
		m.Email = types.StringValue(email)
	}
	mem, err := r.c.MemberByEmail(ctx, email)
	if err != nil {
		resp.Diagnostics.AddError("Listing members failed", err.Error())
		return
	}
	if mem != nil {
		m.Username, m.Status, m.Admin = types.StringValue(mem.Username), types.StringValue("member"), types.BoolValue(mem.IsAdmin)
		if mem.GithubLogin != nil {
			m.GithubLogin = types.StringValue(*mem.GithubLogin)
		} else {
			m.GithubLogin = types.StringNull()
		}
	} else {
		invs, err := r.c.Invites(ctx)
		if err != nil {
			resp.Diagnostics.AddError("Listing invitations failed", err.Error())
			return
		}
		pending := false
		for _, i := range invs {
			if strings.EqualFold(i.Email, email) && i.Status == "sent" {
				pending = true
				m.Admin = types.BoolValue(i.Role == "admin")
			}
		}
		if !pending {
			// neither a member nor invited (removed elsewhere, or the invitation was used and they left)
			resp.State.RemoveResource(ctx)
			return
		}
		m.Status = types.StringValue("invited")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *memberResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m memberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	mem, err := r.c.MemberByEmail(ctx, lower(m.Email))
	if err != nil {
		resp.Diagnostics.AddError("Listing members failed", err.Error())
		return
	}
	if mem == nil {
		resp.Diagnostics.AddWarning("Not joined yet", "The role and GitHub login are applied once "+m.Email.ValueString()+" has accepted the invitation (the next apply after that).")
		m.Status = types.StringValue("invited")
		m.Username = types.StringNull()
	} else {
		if err := r.apply(ctx, mem, &m); err != nil {
			resp.Diagnostics.AddError("Updating the member failed", err.Error())
			return
		}
		m.Username, m.Status = types.StringValue(mem.Username), types.StringValue("member")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (r *memberResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m memberModel
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	mem, err := r.c.MemberByEmail(ctx, lower(m.Email))
	if err != nil {
		resp.Diagnostics.AddError("Listing members failed", err.Error())
		return
	}
	if mem == nil {
		resp.Diagnostics.AddWarning("Invitation left to expire", "agent-zap cannot withdraw an invitation; it expires on its own.")
		return
	}
	if err := r.c.RemoveMember(ctx, mem.Username); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Removing the member failed", err.Error())
	}
}

// ImportState: `tofu import agentzap_member.x bob@example.com`
func (r *memberResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	email := strings.ToLower(strings.TrimSpace(req.ID))
	resp.Diagnostics.Append(resp.State.Set(ctx, &memberModel{
		ID: types.StringValue(email), Email: types.StringValue(email), Admin: types.BoolValue(false),
		GithubLogin: types.StringNull(), FirstName: types.StringNull(), LastName: types.StringNull(), Username: types.StringNull(), Status: types.StringNull(),
	})...)
}

var (
	_ resource.ResourceWithConfigure   = &memberResource{}
	_ resource.ResourceWithImportState = &memberResource{}
)
