// terraform-provider-agentzap manages an agent-zap organisation with OpenTofu or Terraform: members, bots,
// channels, repository routing and device approvals, from git.
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/LoopRight/agent-zap/terraform-provider-agentzap/internal/provider"
)

// set by goreleaser
var version = "dev"

//go:generate go tool tfplugindocs generate --provider-name agentzap

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run with support for debuggers like delve")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: "registry.opentofu.org/loopright/agentzap",
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
