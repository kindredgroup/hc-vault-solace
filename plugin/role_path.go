package solace

import (
	"context"
	"fmt"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/helper/locksutil"
	logical "github.com/hashicorp/vault/sdk/logical"
	"time"
)

const roleStoragePrefix = "roles"

// roleStoragePath returns the storage path for a role
func roleStoragePath(name string) string {
	return fmt.Sprintf("%s/%s", roleStoragePrefix, name)
}

func (b *backend) pathRole() *framework.Path {
	return &framework.Path{
		Pattern: "roles/" + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeString,
				Description: `Name of the role`,
			},
			"config_name": {
				Type:        framework.TypeString,
				Description: `Configuration/backend name associated with the role`,
			},
			"vpn": {
				Type:        framework.TypeString,
				Description: `Name of the VPN`,
			},
			"ttl": {
				Type:        framework.TypeSignedDurationSecond,
				Description: `TTL for the users/creds to be created`,
			},
			"acl_profile": {
				Type:        framework.TypeString,
				Description: `Solace ACL profile name`,
			},
			"client_profile": {
				Type:        framework.TypeString,
				Description: `Solace client profile name`,
			},
			"guaranteed_endpoint_permission_override": {
				Type:        framework.TypeBool,
				Description: `Guaranteed Endpoint Permission Override`,
			},
			"subscription_manager": {
				Type:        framework.TypeBool,
				Description: `Enables subscription manager for client username`,
			},
			"username_prefix": {
				Type:        framework.TypeString,
				Description: `Non-random portion of the username`,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.readRole,
			},
			logical.CreateOperation: &framework.PathOperation{
				Callback: b.createRole,
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.updateRole,
			},
			logical.DeleteOperation: &framework.PathOperation{
				Callback: b.deleteRole,
			},
		},
		ExistenceCheck:  b.roleExCheck,
		HelpSynopsis:    `Role is used to generate dynamic credentials.`,
		HelpDescription: `Role is used to generate dynamic credentials.`,
	}
}

func (b *backend) pathRoleList() *framework.Path {
	return &framework.Path{
		Pattern: "roles/",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ListOperation: &framework.PathOperation{
				Callback: b.listRoles,
			},
		},
	}
}

func (b *backend) listRoles(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	logger := b.Backend.Logger()
	roles, err := req.Storage.List(ctx, roleStoragePrefix+"/")
	if err != nil {
		logger.Error("listRoles", err)
		return nil, err
	}
	logger.Debug("listRoles", "roles", roles)
	return logical.ListResponse(roles), nil
}

func (b *backend) fetchRole(ctx context.Context, req *logical.Request, name string) (*Role, error) {
	lock := locksutil.LockForKey(b.roleLocks, name)
	lock.RLock()
	defer lock.RUnlock()
	return b.fetchRoleInternal(ctx, req, name)
}

// fetchRoleInternal reads a role entry without locking. Callers must hold the role key lock.
func (b *backend) fetchRoleInternal(ctx context.Context, req *logical.Request, name string) (*Role, error) {
	var role Role

	se, err := req.Storage.Get(ctx, roleStoragePath(name))

	if err != nil {
		return nil, err
	}
	if se == nil {
		return nil, nil
	}
	err = se.DecodeJSON(&role)
	// FIXME! first version of Role had TTL as string. Trying to overcome marshalling issues here.
	if err != nil {
		type Role1 struct {
			Name          string
			Vpn           string
			TTL           string
			ConfigName    string
			ACLProfile    string
			ClientProfile string
		}
		var legacyRole Role1
		err = se.DecodeJSON(&legacyRole)
		if err != nil {
			return nil, err
		}
		ttl, err := time.ParseDuration(legacyRole.TTL + "s")
		if err != nil {
			return nil, err
		}
		return &Role{
			Name:          legacyRole.Name,
			Vpn:           legacyRole.Vpn,
			TTL:           ttl,
			ConfigName:    legacyRole.ConfigName,
			ACLProfile:    legacyRole.ACLProfile,
			ClientProfile: legacyRole.ClientProfile,
		}, nil

	}
	return &role, err
}

func (b *backend) readRole(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	nameRaw, ok := data.GetOk("name")
	if !ok {
		return b.readRoleInternal(ctx, req, data)
	}
	lock := locksutil.LockForKey(b.roleLocks, nameRaw.(string))
	lock.RLock()
	defer lock.RUnlock()
	return b.readRoleInternal(ctx, req, data)
}

// readRoleInternal reads a role without locking. Callers must hold the role key lock.
func (b *backend) readRoleInternal(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	logger := b.Backend.Logger()
	logger.Debug("readRole:", "req.Path", req.Path)

	nameRaw, ok := data.GetOk("name")
	if !ok {
		return logical.ErrorResponse("role name is required"), nil
	}
	name := nameRaw.(string)
	role, err := b.fetchRoleInternal(ctx, req, name)
	if err != nil {
		logger.Error("readRole:", "error ", err)
		return nil, err
	}
	if role == nil {
		logger.Debug("readRole", "role not found", name)
		return nil, nil
	}
	return &logical.Response{
		Data: role.ToResponseData(),
	}, nil

}

func (b *backend) createRole(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	nameRaw, ok := data.GetOk("name")
	if !ok {
		return b.createRoleInternal(ctx, req, data)
	}
	lock := locksutil.LockForKey(b.roleLocks, nameRaw.(string))
	lock.Lock()
	defer lock.Unlock()
	return b.createRoleInternal(ctx, req, data)
}

// createRoleInternal validates and persists a new role without locking.
// Callers must hold the role key lock for writing.
func (b *backend) createRoleInternal(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	logger := b.Backend.Logger()
	logger.Debug("createRole:", "path", req.Path, "req.Data", req.Data)

	role, err := data2role(data)
	if err != nil {
		logger.Error("createRole", "error from data2role", err)
		return logical.ErrorResponse("createRole", "error", err), nil
	}
	logger.Debug("createRole", "role from data", role)

	if len(role.Vpn) == 0 {
		return logical.ErrorResponse("createRole", "vpn is required"), nil
	}
	if role.TTL == 0 {
		return logical.ErrorResponse("ttl is required"), nil
	}
	if len(role.ConfigName) == 0 {
		return logical.ErrorResponse("config_name is required"), nil
	}

	// If we didn't receive guaranteed_endpoint_permission_override, switch default to true
	_, ok := data.GetOk("guaranteed_endpoint_permission_override")
	if !ok {
		role.GuaranteedEndpointPermissionOverride = true
	}

	entry, err := logical.StorageEntryJSON(roleStoragePath(role.Name), role)
	if err != nil {
		return logical.ErrorResponse("createRole", "error", err), nil
	}

	err = req.Storage.Put(ctx, entry)
	if err != nil {
		return logical.ErrorResponse("createRole", "error", err), nil
	}

	return &logical.Response{
		Data: role.ToResponseData(),
	}, nil

}

func (b *backend) updateRole(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	// Hold the write lock across the whole read-modify-write cycle so
	// concurrent updates of the same role cannot lose each other's changes.
	nameRaw, ok := data.GetOk("name")
	if !ok {
		return b.updateRoleInternal(ctx, req, data)
	}
	lock := locksutil.LockForKey(b.roleLocks, nameRaw.(string))
	lock.Lock()
	defer lock.Unlock()
	return b.updateRoleInternal(ctx, req, data)
}

func (b *backend) updateRoleInternal(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	logger := b.Backend.Logger()
	logger.Debug("updateRole:", "path", req.Path, "req.Data", req.Data)

	resp, err := b.readRoleInternal(ctx, req, data)
	if err != nil {
		logger.Error("updateRole", err)
		return logical.ErrorResponse("updateRole", "error", err), nil
	}
	if resp == nil {
		return b.createRoleInternal(ctx, req, data)
	}
	if resp.IsError() {
		logger.Error("updateRole", "error", resp.Error())
		return logical.ErrorResponse("updateRole", "error", resp.Data), nil
	}

	role, err := data2role(&framework.FieldData{Raw: resp.Data, Schema: b.pathRole().Fields})
	if err != nil {
		logger.Error("updateRole", "error from data2role", err)
		return logical.ErrorResponse("updateRole", "error", err), nil
	}
	logger.Debug("updateRole", "role from storage", role)

	roleToUpdate, err := data2role(data)
	if err != nil {
		return logical.ErrorResponse("updateRole", "error", "Missing role name in request"), nil
	}
	logger.Debug("updateRole", "role to update", roleToUpdate)

	if role.Vpn != roleToUpdate.Vpn && len(roleToUpdate.Vpn) > 0 {
		role.Vpn = roleToUpdate.Vpn
	}

	if _, ok := req.Data["ttl"]; ok {
		role.TTL = roleToUpdate.TTL
	} else {
		role.TTL = resp.Data["ttl"].(time.Duration)
	}

	if role.ConfigName != roleToUpdate.ConfigName && len(roleToUpdate.ConfigName) > 0 {
		role.ConfigName = roleToUpdate.ConfigName
	}

	if role.ACLProfile != roleToUpdate.ACLProfile && len(roleToUpdate.ACLProfile) > 0 {
		role.ACLProfile = roleToUpdate.ACLProfile
	}

	if role.ClientProfile != roleToUpdate.ClientProfile && len(roleToUpdate.ClientProfile) > 0 {
		role.ClientProfile = roleToUpdate.ClientProfile
	}

	if role.UsernamePrefix != roleToUpdate.UsernamePrefix && len(roleToUpdate.UsernamePrefix) > 0 {
		role.UsernamePrefix = roleToUpdate.UsernamePrefix
	}

	// No way to tell if 'false' came from the data or is just uncheck, so override data2role() here.
	gepoRaw, ok := data.GetOk("guaranteed_endpoint_permission_override")
	if ok {
		role.GuaranteedEndpointPermissionOverride = gepoRaw.(bool)
	}

	smRaw, ok := data.GetOk("subscription_manager")
	if ok {
		role.SubscriptionManager = smRaw.(bool)
	}

	entry, _ := logical.StorageEntryJSON(roleStoragePath(role.Name), role)

	err = req.Storage.Put(ctx, entry)
	if err != nil {
		logger.Error("updateRole", "Storage.Put", err)
		return logical.ErrorResponse("updateRole", "error", err), nil
	}

	return &logical.Response{
		Data: role.ToResponseData(),
	}, nil
}

func (b *backend) deleteRole(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	logger := b.Backend.Logger()
	logger.Debug("deleteRole:", "path", req.Path, "req.Data", req.Data)

	name, ok := data.GetOk("name")
	if !ok {
		return logical.ErrorResponse("role name is required"), nil
	}

	lock := locksutil.LockForKey(b.roleLocks, name.(string))
	lock.Lock()
	defer lock.Unlock()
	err := req.Storage.Delete(ctx, roleStoragePath(name.(string)))
	if err != nil {
		logger.Error("deleteRole", "Storage.Delete", err)
		return logical.ErrorResponse("deleteRole", "error", err), nil
	}
	return nil, nil
}

func (b *backend) roleExCheck(ctx context.Context, req *logical.Request, data *framework.FieldData) (bool, error) {
	resp, err := b.readRole(ctx, req, data)
	if err != nil {
		return false, err
	}
	if resp == nil {
		return false, nil
	}
	if resp.IsError() {
		return false, resp.Error()
	}
	return true, nil
}
