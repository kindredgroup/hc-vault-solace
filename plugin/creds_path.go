package solace

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/vault/sdk/framework"
	logical "github.com/hashicorp/vault/sdk/logical"
)

const (
	SecretType = "password"
	// MaxTTL is approximately 127 days - the maximum lease duration for dynamic credentials
	MaxTTL = time.Duration(11000000000000000)
)

func confData(configName string) *framework.FieldData {
	return &framework.FieldData{
		Raw: map[string]interface{}{
			"config_name": configName,
		},
		Schema: map[string]*framework.FieldSchema{
			"config_name": {
				Type: framework.TypeString,
			},
		},
	}
}

func (b *backend) pathCreds() *framework.Path {
	return &framework.Path{
		Pattern: fmt.Sprintf("creds/%s", framework.GenericNameRegex("role")),
		Fields: map[string]*framework.FieldSchema{
			"role": {
				Type:        framework.TypeString,
				Description: `Role used to generate dynamic credentials (user)`,
			},
			"prefix": {
				Type:        framework.TypeString,
				Description: `When present, prefix will be added to the randomly generated username`,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.rotateCreds,
			},
			logical.RevokeOperation: &framework.PathOperation{
				Callback: b.revokeCreds,
			},
		},
		HelpSynopsis:    `Creates dynamic credentials for given role.`,
		HelpDescription: `Creates dynamic credentials for given role.`,
	}
}

func (b *backend) secretCreds() *framework.Secret {
	return &framework.Secret{
		Type: SecretType,
		Fields: map[string]*framework.FieldSchema{
			"username": {
				Type:        framework.TypeString,
				Description: "Solace username",
			},
			"role": {
				Type:        framework.TypeString,
				Description: "Role used to generate the credentials",
			},
			SecretType: {
				Type:        framework.TypeString,
				Description: "Password for username",
			},
		},
		Renew:  b.renewCreds,
		Revoke: b.revokeCreds,
	}
}

// renewCreds extends the lease of previously issued credentials. It must never
// create or replace broker users: doing so would orphan the credentials the
// client actually holds and defeat lease revocation.
func (b *backend) renewCreds(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	logger := b.Backend.Logger()
	logger.Debug("renewCreds", "path", req.Path)

	roleName, ok := req.Secret.InternalData["role"].(string)
	if !ok {
		return nil, errors.New("secret is missing role internal data")
	}

	role, err := b.fetchRole(ctx, req, roleName)
	if err != nil {
		logger.Error("renewCreds", "error", err)
		return nil, err
	}
	if role == nil {
		logger.Error("renewCreds", "role not found", roleName)
		return logical.ErrorResponse("role not found", "role", roleName), nil
	}

	resp := &logical.Response{Secret: req.Secret}
	resp.Secret.TTL = role.TTL * time.Second
	resp.Secret.MaxTTL = MaxTTL
	return resp, nil
}

func (b *backend) rotateCreds(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	logger := b.Backend.Logger()
	logger.Debug("rotateCreds:")

	roleRaw, ok := data.GetOk("role")
	if !ok {
		return logical.ErrorResponse("role name is required"), nil
	}

	role, err := b.fetchRole(ctx, req, roleRaw.(string))
	if err != nil {
		logger.Error("rotateCreds", "error", err)
		return nil, err
	}
	if role == nil {
		logger.Error("rotateCreds", "role not found", roleRaw.(string))
		return logical.ErrorResponse("role not found", "role", roleRaw.(string)), nil
	}
	logger.Debug("rotateCreds", "role", role)

	cfg, err := b.fetchConfig(ctx, req, confData(role.ConfigName))
	if err != nil {
		logger.Error("rotateCreds", "error", err)
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("config not found", "config", role.ConfigName), nil
	}

	username := uuid.New().String()
	prefix := ""
	if len(role.UsernamePrefix) > 0 {
		prefix = role.UsernamePrefix
	}
	// Prefix from the request overrides role.UsernamePrefix
	prefixRaw, ok := data.GetOk("prefix")
	if ok {
		prefix = prefixRaw.(string)
	}
	if len(prefix) > 0 {
		username = prefix + "-" + strings.SplitN(username, "-", 3)[2]
	}

	logger.Info("rotateCreds: creating user", "role", role, "username", username)
	pwd := uuid.New().String()

	err = createSolaceUser(cfg, role, username, pwd, b.Backend.Logger())
	if err != nil {
		logger.Error("rotateCreds", "error", err)
		return nil, err
	}

	secretD := map[string]interface{}{
		"username":       username,
		"password":       pwd,
		"vpn":            role.Vpn,
		"role":           role.Name,
		"acl_profile":    role.ACLProfile,
		"client_profile": role.ClientProfile,
		"ttl":            role.TTL,
		//"guaranteed_endpoint_permission_override": role.GuaranteedEndpointPermissionOverride,
		"guaranteed_endpoint_permission_override": true,
		"subscription_manager":                    role.SubscriptionManager,
	}
	internalD := map[string]interface{}{
		"username": username,
		"role":     role.Name,
	}
	b.bLock.Lock()
	defer b.bLock.Unlock()
	resp := b.Secret(SecretType).Response(secretD, internalD)
	resp.Secret.MaxTTL = MaxTTL

	resp.Secret.TTL = role.TTL * time.Second
	return resp, nil

}

// secretInternalString returns the string stored under key in the secret's
// internal data, or "" when absent.
func secretInternalString(secret *logical.Secret, key string) string {
	if secret == nil {
		return ""
	}
	s, _ := secret.InternalData[key].(string)
	return s
}

func (b *backend) revokeCreds(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	logger := b.Backend.Logger()
	logger.Debug("revokeCreds", "path", req.Path)

	// The lease's internal data is authoritative; request data is only a
	// fallback for leases issued before internal data carried these fields.
	username := secretInternalString(req.Secret, "username")
	if username == "" {
		userRaw, ok := data.GetOk("username")
		if !ok {
			return logical.ErrorResponse("username is required"), nil
		}
		username = userRaw.(string)
	}

	roleName := secretInternalString(req.Secret, "role")
	if roleName == "" {
		roleRaw, ok := data.GetOk("role")
		if !ok {
			return logical.ErrorResponse("role is required"), nil
		}
		roleName = roleRaw.(string)
	}
	role, err := b.fetchRole(ctx, req, roleName)
	if err != nil {
		logger.Error("revokeCreds", "error", err)
		return nil, err
	}
	if role == nil {
		logger.Error("revokeCreds", "role not found", roleName)
		return logical.ErrorResponse("role not found", "role", roleName), nil
	}

	cfg, err := b.fetchConfig(ctx, req, confData(role.ConfigName))
	if err != nil {
		logger.Error("revokeCreds", "error", err)
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("config not found", "config", role.ConfigName), nil
	}

	logger.Info("revokeCreds: revoking user", "username", username, "role", role)
	_, err = deleteSolaceUser(role, cfg, username, logger)
	if err != nil {
		logger.Error("revokeCreds", "error", err)
		return nil, err
	}
	return nil, err
}
