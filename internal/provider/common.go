package provider

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	"github.com/LoopRight/agent-zap/terraform-provider-agentzap/internal/client"
)

// clientFrom unwraps the provider's client in Configure of resources and data sources.
func clientFrom(data any, diags *diag.Diagnostics) *client.Client {
	if data == nil {
		return nil // the provider is not configured yet (validation)
	}
	c, ok := data.(*client.Client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("expected *client.Client, got %T", data))
		return nil
	}
	return c
}

func strPtr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
