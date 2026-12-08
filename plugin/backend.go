package solace

import (
	"context"
	"fmt"
	"sync"

	"github.com/hashicorp/vault/sdk/framework"
	logical "github.com/hashicorp/vault/sdk/logical"
)

const (
	solaceTypeName = "solace"
	pluginVersion  = "v0.0.56"
)

// Factory creates and configures backend for the plugin main method.
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	if conf == nil {
		return nil, fmt.Errorf("configuration passed into backend is nil")
	}

	b := newBackend()
	b.Backend.Setup(ctx, conf)
	b.Backend.Logger().Debug("SolaceFactory", "paths", b.Backend.Paths)

	return b, nil
}

func newBackend() *backend {
	b := &backend{}

	b.Backend = &framework.Backend{
		Help:        solaceHelp,
		BackendType: logical.TypeLogical,
		PathsSpecial: &logical.Paths{
			SealWrapStorage: []string{
				"config/",
				"role/",
			},
		},
		Paths: []*framework.Path{
			b.pathSolaceConfig(),
			b.pathCreds(),
			b.pathRole(),
			b.pathUser(),
			b.pathRoleList(),
			b.pathConfigList(),
		},
		Secrets: []*framework.Secret{
			b.secretCreds(),
		},
		RunningVersion: pluginVersion,
	}

	return b
}

type backend struct {
	*framework.Backend
	// bLock serializes read-modify-write cycles on config and role storage
	// entries so concurrent updates cannot lose each other's changes.
	// SEMP calls to Solace are deliberately not covered: Solace handles
	// concurrent requests on its own.
	bLock sync.RWMutex
}

const solaceHelp = `
Solace secrets engine manages credentials in Solace boxes/VMRs.
`
