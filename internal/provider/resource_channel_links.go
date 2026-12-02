package provider

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/LoopRight/agent-zap/terraform-provider-agentzap/internal/client"
)

// agentzap_channel_member and agentzap_channel_repo: one link between a channel and a member / a repository.
// Both are "present or not", identified as "<channel>/<username>" and "<channel>/<owner>/<name>".

type linkKind struct {
	typeName, attr, attrDoc, doc string
	normalize                    func(string) (string, error)
	present                      func(ch *client.Channel, v string) bool
	add, remove                  func(c *client.Client, ctx context.Context, channel, v string) error
}

var repoRe = regexp.MustCompile(`^[\w.-]+/[\w.-]+$`)

var memberLink = linkKind{
	typeName: "_channel_member", attr: "username",
	attrDoc: "Member's (or bot's) username.",
	doc:     "A member of a channel (private channels: who may read it; public ones: who is in it). Destroying it removes them from the channel.",
	normalize: func(s string) (string, error) {
		return strings.ToLower(strings.TrimSpace(s)), nil
	},
	present: func(ch *client.Channel, v string) bool { return slices.Contains(ch.Members, v) },
	add:     func(c *client.Client, ctx context.Context, ch, v string) error { return c.AddChannelMember(ctx, ch, v) },
	remove:  func(c *client.Client, ctx context.Context, ch, v string) error { return c.RemoveChannelMember(ctx, ch, v) },
}

var repoLink = linkKind{
	typeName: "_channel_repo", attr: "repo",
	attrDoc: "Repository `owner/name`: its CI failures and events are routed to the channel.",
	doc:     "Routes a repository to a channel: CI failures (and bridge events for the repository) are posted there.",
	normalize: func(s string) (string, error) {
		v := strings.ToLower(strings.TrimSpace(s))
		if !repoRe.MatchString(v) {
			return "", fmt.Errorf("a repository is owner/name, got %q", s)
		}
		return v, nil
	},
	present: func(ch *client.Channel, v string) bool { return slices.Contains(ch.Repos, v) },
	add:     func(c *client.Client, ctx context.Context, ch, v string) error { return c.AddRepo(ctx, ch, v) },
	remove:  func(c *client.Client, ctx context.Context, ch, v string) error { return c.RemoveRepo(ctx, ch, v) },
}

type linkResource struct {
	k linkKind
	c *client.Client
}

func NewChannelMemberResource() resource.Resource { return &linkResource{k: memberLink} }
func NewChannelRepoResource() resource.Resource   { return &linkResource{k: repoLink} }

func (r *linkResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + r.k.typeName
}

func (r *linkResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.c = clientFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *linkResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		MarkdownDescription: r.k.doc,
		Attributes: map[string]schema.Attribute{
			"id":      schema.StringAttribute{Computed: true, MarkdownDescription: "`<channel>/<" + r.k.attr + ">`.", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"channel": schema.StringAttribute{Required: true, MarkdownDescription: "Channel name (without `#`).", PlanModifiers: replace},
			r.k.attr:  schema.StringAttribute{Required: true, MarkdownDescription: r.k.attrDoc, PlanModifiers: replace},
		},
	}
}

// The attribute name differs per kind (username / repo), so attributes are read and written by path rather than
// through a model struct.

func (r *linkResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var channel, target types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("channel"), &channel)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root(r.k.attr), &target)...)
	if resp.Diagnostics.HasError() {
		return
	}
	ch := chanName(channel)
	v, err := r.k.normalize(target.ValueString())
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root(r.k.attr), "Invalid value", err.Error())
		return
	}
	if err := r.k.add(r.c, ctx, ch, v); err != nil {
		resp.Diagnostics.AddError("Adding to the channel failed", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), ch+"/"+v)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("channel"), channel)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(r.k.attr), target)...)
}

func (r *linkResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var channel, target types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("channel"), &channel)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root(r.k.attr), &target)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := r.k.normalize(target.ValueString())
	if err != nil {
		resp.State.RemoveResource(ctx)
		return
	}
	ch, err := r.c.Channel(ctx, chanName(channel))
	if client.IsNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		resp.Diagnostics.AddError("Reading the channel failed", err.Error())
		return
	}
	if ch.Archived || !r.k.present(ch, v) {
		resp.State.RemoveResource(ctx)
	}
}

func (r *linkResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	// both attributes force replacement
	resp.State.Raw = req.Plan.Raw
}

func (r *linkResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var channel, target types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("channel"), &channel)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root(r.k.attr), &target)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, _ := r.k.normalize(target.ValueString())
	if err := r.k.remove(r.c, ctx, chanName(channel), v); err != nil && !client.IsNotFound(err) {
		resp.Diagnostics.AddError("Removing from the channel failed", err.Error())
	}
}

// ImportState: `tofu import agentzap_channel_member.x deploys/bob`, `… agentzap_channel_repo.x deploys/acme/api`
func (r *linkResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	ch, v, ok := strings.Cut(strings.TrimSpace(req.ID), "/")
	if !ok || ch == "" || v == "" {
		resp.Diagnostics.AddError("Invalid import ID", "expected <channel>/<"+r.k.attr+">")
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("channel"), strings.TrimPrefix(ch, "#"))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(r.k.attr), v)...)
}

var (
	_ resource.ResourceWithConfigure   = &linkResource{}
	_ resource.ResourceWithImportState = &linkResource{}
)
