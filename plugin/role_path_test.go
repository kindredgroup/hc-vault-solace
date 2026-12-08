package solace

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	logical "github.com/hashicorp/vault/sdk/logical"
)

const (
	testRoleName                         = "test1role"
	testRolePath                         = "roles/test1role"
	wrongRole                            = "does-not-exist"
	wrongRolePath                        = "roles/does-not-exist"
	credTTL                              = 1
	guaranteedEndpointPermissionOverride = true
	testUserPrefix                       = "slowBoring"
)

func roleData(be *backend, raw map[string]interface{}) *framework.FieldData {
	return &framework.FieldData{Raw: raw, Schema: be.pathRole().Fields}
}

// listKeys lists the given path and returns the response keys; nil when the list is empty.
func listKeys(t *testing.T, b logical.Backend, cfg *logical.BackendConfig, path string) []string {
	t.Helper()
	resp, err := callBackend(path, logical.ListOperation, b, cfg)
	requireSuccessResponse(t, "list "+path, resp, err)
	if resp == nil {
		t.Fatalf("list %s: missing response", path)
	}
	if resp.Data == nil || resp.Data["keys"] == nil {
		return nil
	}
	return resp.Data["keys"].([]string)
}

func fetchAndCheckOne(t *testing.T, b logical.Backend, cfg *logical.BackendConfig, path string, searchStr string) bool {
	t.Helper()
	keys := listKeys(t, b, cfg, path)
	return len(keys) > 0 && keys[0] == searchStr
}

func fetchAndCheckRole(t *testing.T, b logical.Backend, cfg *logical.BackendConfig, searchStr string) bool {
	return fetchAndCheckOne(t, b, cfg, "roles/", searchStr)
}

func createRole(b logical.Backend, cfg *logical.BackendConfig) (*logical.Response, error) {
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)
	pl := map[string]interface{}{
		"name":            testRoleName,
		"vpn":             testVpn(),
		"ttl":             credTTL,
		"acl_profile":     aclProfile(),
		"client_profile":  nil,
		"config_name":     "default",
		"username_prefix": testUserPrefix,
	}
	return callBackend(testRolePath, logical.CreateOperation, pl, b, cfg)
}

func testRolePayload(name string) map[string]interface{} {
	return map[string]interface{}{
		"name":        name,
		"vpn":         testVpn(),
		"ttl":         credTTL,
		"config_name": "default",
		"acl_profile": aclProfile(),
	}
}

func updateTestRole(t *testing.T, action string, data map[string]interface{}) (logical.Backend, *logical.BackendConfig, *logical.Response) {
	t.Helper()
	b, cfg := getBackend(t)
	createTestRole(t, b, cfg)

	resp, err := callBackend(testRolePath, logical.UpdateOperation, data, b, cfg)
	requireResponseData(t, action, resp, err)
	return b, cfg, resp
}

func TestListRoles(t *testing.T) {
	b, cfg := getBackend(t)
	createTestRole(t, b, cfg)
	if !fetchAndCheckRole(t, b, cfg, testRoleName) {
		t.Fatal("Created role not found")
	}
	if fetchAndCheckRole(t, b, cfg, wrongRole) {
		t.Fatal("Non-existing role found")
	}
}

// TestListRolesEmpty tests listing roles when none exist
func TestListRolesEmpty(t *testing.T) {
	b, cfg := getBackend(t)

	// Should return empty list or nil keys
	if keys := listKeys(t, b, cfg, "roles/"); len(keys) > 0 {
		t.Fatalf("Expected empty list, got %d roles", len(keys))
	}
}

// TestListRolesMultiple tests listing multiple roles
func TestListRolesMultiple(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	// Create multiple roles
	roleNames := []string{"list-role-a", "list-role-b", "list-role-c"}
	for _, roleName := range roleNames {
		pl := testRolePayload(roleName)
		resp, err := callBackend("roles/"+roleName, logical.CreateOperation, pl, b, cfg)
		requireSuccessResponse(t, "create role "+roleName, resp, err)
	}

	// List all roles
	keyList := listKeys(t, b, cfg, "roles/")
	if len(keyList) < len(roleNames) {
		t.Fatalf("Expected at least %d roles, got %d", len(roleNames), len(keyList))
	}

	// Verify all created roles are in the list
	keyMap := make(map[string]bool)
	for _, k := range keyList {
		keyMap[k] = true
	}
	for _, roleName := range roleNames {
		if !keyMap[roleName] {
			t.Fatalf("Role %s not found in list", roleName)
		}
	}
}

// TestListRolesAfterDelete tests that deleted roles don't appear in list
func TestListRolesAfterDelete(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	// Create a role
	roleName := "delete-from-list-role"
	pl := testRolePayload(roleName)
	resp, err := callBackend("roles/"+roleName, logical.CreateOperation, pl, b, cfg)
	requireSuccessResponse(t, "create role "+roleName, resp, err)

	// Verify role is in list
	found := false
	for _, k := range listKeys(t, b, cfg, "roles/") {
		if k == roleName {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("Role should be in list before deletion")
	}

	// Delete the role
	resp, err = callBackend("roles/"+roleName, logical.DeleteOperation, b, cfg)
	requireSuccessResponse(t, "delete role "+roleName, resp, err)

	// Verify role is no longer in list
	for _, k := range listKeys(t, b, cfg, "roles/") {
		if k == roleName {
			t.Fatal("Deleted role should not be in list")
		}
	}
}

// TestConcurrentRoleUpdatesPreserveBothChanges verifies the whole
// read-modify-write cycle of updateRole is atomic: two concurrent updates
// of different fields on the same role must both survive.
func TestConcurrentRoleUpdatesPreserveBothChanges(t *testing.T) {
	be, cfg := getTypedBackend(t)
	putJSONEntry(t, cfg.StorageView, roleStoragePath("racerole"), &Role{
		Name:          "racerole",
		Vpn:           "vpn0",
		TTL:           60,
		ConfigName:    "default",
		ACLProfile:    "acl0",
		ClientProfile: "cp0",
	})

	store := newRendezvousStorage(cfg.StorageView, 2, time.Second)
	var wg sync.WaitGroup
	update := func(raw map[string]interface{}) {
		defer wg.Done()
		resp, err := be.updateRole(context.Background(), &logical.Request{Storage: store}, roleData(be, raw))
		if err != nil {
			t.Error(err)
			return
		}
		if resp.IsError() {
			t.Error(resp.Error())
		}
	}
	wg.Add(2)
	go update(map[string]interface{}{"name": "racerole", "acl_profile": "aclA"})
	go update(map[string]interface{}{"name": "racerole", "client_profile": "cpB"})
	wg.Wait()

	got, err := be.fetchRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, "racerole")
	if err != nil {
		t.Fatal(err)
	}
	if got.ACLProfile != "aclA" || got.ClientProfile != "cpB" {
		t.Fatalf("lost update: got acl=%q client_profile=%q, want acl=%q client_profile=%q", got.ACLProfile, got.ClientProfile, "aclA", "cpB")
	}
}

func TestRoleUpdatesForDifferentKeysRunConcurrently(t *testing.T) {
	be, cfg := getTypedBackend(t)
	for _, name := range []string{"roleA", "roleB"} {
		putJSONEntry(t, cfg.StorageView, roleStoragePath(name), &Role{
			Name:          name,
			Vpn:           "vpn",
			TTL:           time.Minute,
			ConfigName:    "default",
			ACLProfile:    "initial",
			ClientProfile: "client",
		})
	}

	store := &gatedGetStorage{
		Storage: cfg.StorageView,
		arrived: make(chan string, 2),
		release: make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(store.release) }) }
	var wg sync.WaitGroup
	defer func() {
		release()
		wg.Wait()
	}()

	for _, update := range []struct {
		name string
		acl  string
	}{
		{"roleA", "aclA"},
		{"roleB", "aclB"},
	} {
		update := update
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := be.updateRole(context.Background(), &logical.Request{Storage: store}, roleData(be, map[string]interface{}{
				"name": update.name, "acl_profile": update.acl,
			}))
			if err != nil {
				t.Error(err)
			} else if resp.IsError() {
				t.Error(resp.Error())
			}
		}()
	}

	for i := 0; i < 2; i++ {
		select {
		case <-store.arrived:
		case <-time.After(time.Second):
			t.Fatal("updates for different role keys were serialized")
		}
	}
	release()
	wg.Wait()

	for name, wantACL := range map[string]string{"roleA": "aclA", "roleB": "aclB"} {
		got, err := be.fetchRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, name)
		if err != nil {
			t.Fatal(err)
		}
		if got.ACLProfile != wantACL {
			t.Errorf("%s ACL profile = %q, want %q", name, got.ACLProfile, wantACL)
		}
	}
}

// errorStorage is a configurable storage that can fail on specific operations
type errorStorage struct {
	logical.Storage
	failGet    bool
	failPut    bool
	failDelete bool
	failList   bool
}

func (e *errorStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	if e.failGet {
		return nil, fmt.Errorf("simulated Get failure")
	}
	return e.Storage.Get(ctx, key)
}

func (e *errorStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if e.failPut {
		return fmt.Errorf("simulated Put failure")
	}
	return e.Storage.Put(ctx, entry)
}

func (e *errorStorage) Delete(ctx context.Context, key string) error {
	if e.failDelete {
		return fmt.Errorf("simulated Delete failure")
	}
	return e.Storage.Delete(ctx, key)
}

func (e *errorStorage) List(ctx context.Context, prefix string) ([]string, error) {
	if e.failList {
		return nil, fmt.Errorf("simulated List failure")
	}
	return e.Storage.List(ctx, prefix)
}

// TestListRolesStorageError tests listRoles when storage returns an error
func TestListRolesStorageError(t *testing.T) {
	be, cfg := getTypedBackend(t)

	failStore := &errorStorage{Storage: cfg.StorageView, failList: true}

	_, err := be.listRoles(context.Background(), &logical.Request{Storage: failStore}, nil)
	if err == nil {
		t.Fatal("Expected error from storage failure, got nil")
	}
}

// TestFetchRoleStorageError tests fetchRole when Storage.Get fails
func TestFetchRoleStorageError(t *testing.T) {
	be, cfg := getTypedBackend(t)

	failStore := &errorStorage{Storage: cfg.StorageView, failGet: true}

	_, err := be.fetchRole(context.Background(), &logical.Request{Storage: failStore}, "any-role")
	if err == nil {
		t.Fatal("Expected error from storage Get failure, got nil")
	}
}

// TestCreateRoleStorageError tests createRole when Storage.Put fails
func TestCreateRoleStorageError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, be, cfg)

	failStore := &errorStorage{Storage: cfg.StorageView, failPut: true}

	data := roleData(be, map[string]interface{}{
		"name":        "storage-fail-role",
		"vpn":         testVpn(),
		"ttl":         credTTL,
		"config_name": "default",
	})
	resp, err := be.createRole(context.Background(), &logical.Request{Storage: failStore}, data)
	requireAnyErrorResponse(t, resp, err)
}

// TestDeleteRoleStorageError tests deleteRole when Storage.Delete fails
func TestDeleteRoleStorageError(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// First create a role with normal storage
	createTestRole(t, be, cfg)

	// Now try to delete with failing storage
	failStore := &errorStorage{Storage: cfg.StorageView, failDelete: true}

	data := roleData(be, map[string]interface{}{"name": testRoleName})
	resp, err := be.deleteRole(context.Background(), &logical.Request{Storage: failStore}, data)
	requireAnyErrorResponse(t, resp, err)
}

// TestUpdateRoleStorageError tests updateRole when Storage.Put fails
func TestUpdateRoleStorageError(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// First create a role with normal storage
	createTestRole(t, be, cfg)

	// Now try to update with storage that fails on Put but not Get
	failStore := &errorStorage{Storage: cfg.StorageView, failPut: true}

	data := roleData(be, map[string]interface{}{
		"name":            testRoleName,
		"username_prefix": "updated-prefix",
	})
	resp, err := be.updateRole(context.Background(), &logical.Request{Storage: failStore}, data)
	requireAnyErrorResponse(t, resp, err)
}

// TestUpdateRoleReadError tests updateRole when readRole returns an error
func TestUpdateRoleReadError(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Store invalid JSON to trigger readRole error
	putRawEntry(t, cfg.StorageView, "roles/update-corrupted-role", "{invalid json")

	// Try to update the corrupted role
	data := roleData(be, map[string]interface{}{
		"name":            "update-corrupted-role",
		"username_prefix": "newprefix",
	})
	resp, err := be.updateRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	// readRole returns (nil, error) for corrupted data, so updateRole should return error response
	if err != nil {
		// This is acceptable - error propagated
		return
	}
	if resp != nil && resp.IsError() {
		// This is also acceptable - error response returned
		return
	}
	t.Fatal("Expected error for corrupted role data")
}

// TestUpdateRoleWithDifferentVpn tests updateRole when VPN is changed
func TestUpdateRoleWithDifferentVpn(t *testing.T) {
	be, cfg := getTypedBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, be, cfg)

	// Create a role
	pl := map[string]interface{}{
		"name":        "vpn-change-role",
		"vpn":         testVpn(),
		"ttl":         credTTL,
		"config_name": "default",
		"acl_profile": aclProfile(),
	}
	resp, err := callBackend("roles/vpn-change-role", logical.CreateOperation, pl, be, cfg)
	requireSuccessResponse(t, "create role vpn-change-role", resp, err)

	// Update with a "different" VPN value (still test VPN but triggers the branch)
	data := roleData(be, map[string]interface{}{
		"name": "vpn-change-role",
		"vpn":  testVpn(),
	})
	resp, err = be.updateRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	requireResponseData(t, "updateRole", resp, err)
}

// TestCreateRoleData2RoleError tests createRole when data2role fails
func TestCreateRoleData2RoleError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, be, cfg)

	// Create FieldData with empty name to trigger data2role error
	data := roleData(be, map[string]interface{}{
		"name":        "", // Empty name triggers error in data2role
		"vpn":         testVpn(),
		"ttl":         credTTL,
		"config_name": "default",
	})
	resp, err := be.createRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	requireAnyErrorResponse(t, resp, err)
}

// TestUpdateRoleData2RoleErrorFromStorage tests updateRole when data2role fails on storage data
func TestUpdateRoleData2RoleErrorFromStorage(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Store a role with empty name in storage (malformed data)
	// This will cause data2role to fail when reading from storage
	malformedRole := map[string]interface{}{
		"name":        "", // Empty name - will cause data2role to fail
		"vpn":         testVpn(),
		"ttl":         3600,
		"config_name": "default",
	}

	putJSONEntry(t, cfg.StorageView, "roles/malformed-storage-role", malformedRole)

	// Try to update - readRole will succeed but data2role on resp.Data will fail
	data := roleData(be, map[string]interface{}{
		"name":            "malformed-storage-role",
		"username_prefix": "newprefix",
	})
	resp, err := be.updateRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	requireAnyErrorResponse(t, resp, err)
}

// TestUpdateRoleIsErrorResponse tests updateRole when readRole returns an error response
func TestUpdateRoleIsErrorResponse(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Call updateRole with missing name - readRole returns error response
	data := roleData(be, map[string]interface{}{})
	resp, err := be.updateRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	requireAnyErrorResponse(t, resp, err)
}

// TestRoleExCheckRoleExists tests roleExCheck when role exists
func TestRoleExCheckRoleExists(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Create a role first
	createTestRole(t, be, cfg)

	// Check if role exists
	data := roleData(be, map[string]interface{}{"name": testRoleName})
	exists, err := be.roleExCheck(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	if err != nil {
		t.Fatalf("roleExCheck returned error: %v", err)
	}
	if !exists {
		t.Fatal("Expected role to exist, got false")
	}
}

// TestRoleExCheckRoleNotExists tests roleExCheck when role doesn't exist
func TestRoleExCheckRoleNotExists(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Check for non-existent role
	data := roleData(be, map[string]interface{}{"name": "non-existent-role"})
	exists, err := be.roleExCheck(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	if err != nil {
		t.Fatalf("roleExCheck returned error: %v", err)
	}
	if exists {
		t.Fatal("Expected role to not exist, got true")
	}
}

// TestRoleExCheckReadError tests roleExCheck when readRole returns an error
func TestRoleExCheckReadError(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Store invalid JSON to trigger readRole error
	putRawEntry(t, cfg.StorageView, "roles/corrupted-excheck-role", "{invalid json")

	// Check for corrupted role
	data := roleData(be, map[string]interface{}{"name": "corrupted-excheck-role"})
	exists, err := be.roleExCheck(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	if err == nil {
		t.Fatal("Expected error from corrupted role, got nil")
	}
	if exists {
		t.Fatal("Expected exists to be false on error")
	}
}

// TestRoleExCheckMissingName tests roleExCheck when name is missing
func TestRoleExCheckMissingName(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Call with empty data (no name)
	data := roleData(be, map[string]interface{}{})
	exists, err := be.roleExCheck(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	// readRole returns error response for missing name, which becomes an error from roleExCheck
	if err == nil {
		t.Fatal("Expected error for missing name")
	}
	if exists {
		t.Fatal("Expected exists to be false on error")
	}
}

func TestCreateRole(t *testing.T) {
	b, cfg := getBackend(t)
	resp, err := createRole(b, cfg)
	requireResponseData(t, "create role", resp, err)

	resp, err = callBackend(testRolePath, logical.ReadOperation, b, cfg)
	requireResponseData(t, "read role", resp, err)

	resp, err = callBackend(testRolePath, logical.DeleteOperation, b, cfg)
	requireSuccessResponse(t, "delete role", resp, err)

	resp, err = callBackend(testRolePath, logical.ReadOperation, b, cfg)
	if resp != nil {
		t.Fatal("Found deleted role")
	}
	if err != nil {
		t.Fatal(err)
	}
}

// TestCreateRoleMissingVpn tests createRole with missing VPN
func TestCreateRoleMissingVpn(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	pl := map[string]interface{}{
		"name":        "test-role-no-vpn",
		"ttl":         credTTL,
		"config_name": "default",
		// "vpn" is missing
	}
	resp, err := callBackend("roles/test-role-no-vpn", logical.CreateOperation, pl, b, cfg)
	requireAnyErrorResponse(t, resp, err)
}

// TestCreateRoleMissingTTL tests createRole with missing TTL
func TestCreateRoleMissingTTL(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	pl := map[string]interface{}{
		"name":        "test-role-no-ttl",
		"vpn":         testVpn(),
		"config_name": "default",
		// "ttl" is missing (will be 0)
	}
	resp, err := callBackend("roles/test-role-no-ttl", logical.CreateOperation, pl, b, cfg)
	requireAnyErrorResponse(t, resp, err)
}

// TestCreateRoleMissingConfigName tests createRole with missing config_name
func TestCreateRoleMissingConfigName(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	pl := map[string]interface{}{
		"name": "test-role-no-config",
		"vpn":  testVpn(),
		"ttl":  credTTL,
		// "config_name" is missing
	}
	resp, err := callBackend("roles/test-role-no-config", logical.CreateOperation, pl, b, cfg)
	requireAnyErrorResponse(t, resp, err)
}

// TestCreateRoleWithExplicitGEPO tests createRole with explicit guaranteed_endpoint_permission_override
func TestCreateRoleWithExplicitGEPO(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	pl := map[string]interface{}{
		"name":        "test-role-gepo",
		"vpn":         testVpn(),
		"ttl":         credTTL,
		"config_name": "default",
		"guaranteed_endpoint_permission_override": false, // Explicitly set to false
	}
	resp, err := callBackend("roles/test-role-gepo", logical.CreateOperation, pl, b, cfg)
	requireResponseData(t, "create role test-role-gepo", resp, err)

	// Read the role back and verify GEPO is false
	resp, err = callBackend("roles/test-role-gepo", logical.ReadOperation, b, cfg)
	requireResponseData(t, "read role test-role-gepo", resp, err)
	gepo, ok := resp.Data["guaranteed_endpoint_permission_override"].(bool)
	if !ok {
		t.Fatal("guaranteed_endpoint_permission_override not found in response")
	}
	if gepo != false {
		t.Fatalf("Expected GEPO to be false, got %v", gepo)
	}
}

func TestReadRole(t *testing.T) {
	b, cfg := getBackend(t)
	resp, err := callBackend(wrongRolePath, logical.ReadOperation, b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if resp != nil {
		t.Fatal("Found non-existing role")
	}
}

func createdTestRoleData(t *testing.T) map[string]interface{} {
	t.Helper()
	b, cfg := getBackend(t)
	createTestRole(t, b, cfg)

	resp, err := callBackend(testRolePath, logical.ReadOperation, b, cfg)
	return requireResponseData(t, "read role", resp, err)
}

func TestReadRoleReturnsName(t *testing.T) {
	if got := createdTestRoleData(t)["name"]; got != testRoleName {
		t.Errorf("name = %v, want %q", got, testRoleName)
	}
}

func TestReadRoleReturnsVpn(t *testing.T) {
	if got := createdTestRoleData(t)["vpn"]; got != testVpn() {
		t.Errorf("vpn = %v, want %q", got, testVpn())
	}
}

func TestReadRoleReturnsConfigName(t *testing.T) {
	if got := createdTestRoleData(t)["config_name"]; got != "default" {
		t.Errorf("config_name = %v, want %q", got, "default")
	}
}

func TestReadRoleReturnsACLProfile(t *testing.T) {
	if got := createdTestRoleData(t)["acl_profile"]; got != aclProfile() {
		t.Errorf("acl_profile = %v, want %q", got, aclProfile())
	}
}

func TestReadRoleReturnsUsernamePrefix(t *testing.T) {
	if got := createdTestRoleData(t)["username_prefix"]; got != testUserPrefix {
		t.Errorf("username_prefix = %v, want %q", got, testUserPrefix)
	}
}

func TestReadRoleReturnsGEPOAsBool(t *testing.T) {
	if _, ok := createdTestRoleData(t)["guaranteed_endpoint_permission_override"].(bool); !ok {
		t.Fatal("guaranteed_endpoint_permission_override should be a bool")
	}
}

func TestReadRoleReturnsSubscriptionManagerAsBool(t *testing.T) {
	if _, ok := createdTestRoleData(t)["subscription_manager"].(bool); !ok {
		t.Fatal("subscription_manager should be a bool")
	}
}

// TestReadRoleMissingName tests readRole with missing name (direct call)
func TestReadRoleMissingName(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Call readRole directly with empty FieldData (no name)
	emptyData := roleData(be, map[string]interface{}{})
	resp, err := be.readRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, emptyData)
	requireAnyErrorResponse(t, resp, err)
}

// TestReadRoleWithFetchError tests readRole when fetchRole returns an error
func TestReadRoleWithFetchError(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Store invalid JSON to trigger fetchRole error
	putRawEntry(t, cfg.StorageView, "roles/corrupted-role", "{invalid json")

	// Try to read the corrupted role
	data := roleData(be, map[string]interface{}{"name": "corrupted-role"})
	_, err := be.readRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	if err == nil {
		t.Fatal("Expected error for corrupted role data, got nil")
	}
}

// TestReadRoleAllFields tests that all role fields are returned correctly
func TestReadRoleAllFields(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	// Create a role with all fields set
	pl := testRolePayload("full-role")
	pl["ttl"] = 3600
	pl["client_profile"] = clientProfile()
	pl["username_prefix"] = "fulltest"
	pl["guaranteed_endpoint_permission_override"] = false
	pl["subscription_manager"] = true
	resp, err := callBackend("roles/full-role", logical.CreateOperation, pl, b, cfg)
	requireSuccessResponse(t, "create role full-role", resp, err)

	// Read and verify all fields
	resp, err = callBackend("roles/full-role", logical.ReadOperation, b, cfg)
	requireResponseData(t, "read role full-role", resp, err)

	// Check all fields
	expectedFields := []string{
		"name", "vpn", "ttl", "config_name", "acl_profile",
		"client_profile", "username_prefix",
		"guaranteed_endpoint_permission_override", "subscription_manager",
	}
	for _, field := range expectedFields {
		if _, ok := resp.Data[field]; !ok {
			t.Fatalf("Missing field '%s' in response", field)
		}
	}

	// Verify specific values
	if resp.Data["client_profile"].(string) != clientProfile() {
		t.Fatalf("Expected client_profile '%s', got '%s'", clientProfile(), resp.Data["client_profile"])
	}
	if resp.Data["subscription_manager"].(bool) != true {
		t.Fatal("Expected subscription_manager to be true")
	}
	if resp.Data["guaranteed_endpoint_permission_override"].(bool) != false {
		t.Fatal("Expected GEPO to be false")
	}
}

// Deleting non-existing key succeeds somehow
func TestDeleteRole(t *testing.T) {
	b, cfg := getBackend(t)
	resp, err := callBackend(wrongRolePath, logical.DeleteOperation, b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if resp != nil {
		t.Log(resp.Data)
	}
	if resp.IsError() {
		t.Fatal("Deleting non-existing role failed")
	}
}

// TestDeleteRoleExisting tests deleting an existing role
func TestDeleteRoleExisting(t *testing.T) {
	b, cfg := getBackend(t)

	// Create a role first
	createTestRole(t, b, cfg)

	// Verify role exists
	resp, err := callBackend(testRolePath, logical.ReadOperation, b, cfg)
	requireResponseData(t, "read role", resp, err)

	// Delete the role
	resp, err = callBackend(testRolePath, logical.DeleteOperation, b, cfg)
	requireSuccessResponse(t, "delete role", resp, err)

	// Verify role no longer exists
	resp, err = callBackend(testRolePath, logical.ReadOperation, b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if resp != nil {
		t.Fatal("Role still exists after deletion")
	}
}

// TestDeleteRoleAndRecreate tests deleting and recreating a role
func TestDeleteRoleAndRecreate(t *testing.T) {
	b, cfg := getBackend(t)

	// Create a role
	createTestRole(t, b, cfg)

	// Delete the role
	resp, err := callBackend(testRolePath, logical.DeleteOperation, b, cfg)
	requireSuccessResponse(t, "delete role", resp, err)

	// Recreate the role with different settings
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)
	pl := map[string]interface{}{
		"name":            testRoleName,
		"vpn":             testVpn(),
		"ttl":             100, // Different TTL
		"config_name":     "default",
		"acl_profile":     aclProfile(),
		"username_prefix": "recreated",
	}
	resp, err = callBackend(testRolePath, logical.CreateOperation, pl, b, cfg)
	requireResponseData(t, "recreate role", resp, err)

	// Verify recreated role has new settings
	resp, err = callBackend(testRolePath, logical.ReadOperation, b, cfg)
	requireResponseData(t, "read recreated role", resp, err)
	if resp.Data["username_prefix"].(string) != "recreated" {
		t.Fatalf("Expected username_prefix 'recreated', got '%s'", resp.Data["username_prefix"].(string))
	}
}

// TestDeleteRoleMultiple tests deleting multiple roles
func TestDeleteRoleMultiple(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	// Create multiple roles
	roles := []string{"delete-test-role1", "delete-test-role2", "delete-test-role3"}
	for _, roleName := range roles {
		pl := testRolePayload(roleName)
		resp, err := callBackend("roles/"+roleName, logical.CreateOperation, pl, b, cfg)
		requireSuccessResponse(t, "create role "+roleName, resp, err)
	}

	// Delete each role and verify
	for _, roleName := range roles {
		resp, err := callBackend("roles/"+roleName, logical.DeleteOperation, b, cfg)
		requireSuccessResponse(t, "delete role "+roleName, resp, err)

		// Verify deletion
		resp, err = callBackend("roles/"+roleName, logical.ReadOperation, b, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if resp != nil {
			t.Fatalf("Role %s still exists after deletion", roleName)
		}
	}
}

// TestDeleteRoleMissingName tests deleteRole with missing name (direct call)
func TestDeleteRoleMissingName(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Call deleteRole directly with empty FieldData (no name)
	emptyData := roleData(be, map[string]interface{}{})
	resp, err := be.deleteRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, emptyData)
	requireAnyErrorResponse(t, resp, err)
}

func TestUpdateRole(t *testing.T) {
	b, cfg := getBackend(t)
	createTestRole(t, b, cfg)
	pl := map[string]interface{}{
		"name":           testRoleName,
		"ttl":            "0s",
		"acl_profile":    aclProfile(),
		"client_profile": clientProfile(),
	}
	resp, err := callBackend(testRolePath, logical.UpdateOperation, pl, b, cfg)
	requireSuccessResponse(t, "update role", resp, err)
	resp, err = callBackend(testRolePath, logical.ReadOperation, b, cfg)
	requireResponseData(t, "read role", resp, err)
	role := Role{
		Vpn:                                  resp.Data["vpn"].(string),
		TTL:                                  time.Duration(resp.Data["ttl"].(time.Duration)),
		ACLProfile:                           resp.Data["acl_profile"].(string),
		ClientProfile:                        resp.Data["client_profile"].(string),
		GuaranteedEndpointPermissionOverride: resp.Data["guaranteed_endpoint_permission_override"].(bool),
		UsernamePrefix:                       resp.Data["username_prefix"].(string),
	}
	if role.TTL.String() != pl["ttl"] {
		t.Fatal("TTLs are different, ttl set = " + pl["ttl"].(string) + ", ttl received = " + role.TTL.String())
	}

	if role.Vpn != testVpn() {
		t.Fatal("Vpn disappeared")
	}
	if role.ACLProfile != aclProfile() {
		t.Fatalf("ACL profile disappeared, profile read = %s", resp.Data["acl_profile"].(string))
	}
	if role.ClientProfile != clientProfile() {
		t.Fatal("Client profile disappeared")
	}
	if role.GuaranteedEndpointPermissionOverride != guaranteedEndpointPermissionOverride {
		t.Fatalf("GuaranteedEndpointPermissionOverride received: %t, needed: %t", role.GuaranteedEndpointPermissionOverride, guaranteedEndpointPermissionOverride)
	}
	if role.UsernamePrefix != testUserPrefix {
		t.Fatalf("Received username_prefix: %s, expected: %s", role.UsernamePrefix, testUserPrefix)
	}
}

func TestUpdateRolePreservesTTLWhenOmitted(t *testing.T) {
	b, cfg := getBackend(t)
	createTestRole(t, b, cfg)

	resp, err := callBackend(testRolePath, logical.ReadOperation, b, cfg)
	initialData := requireResponseData(t, "read role before partial update", resp, err)
	initialTTL := initialData["ttl"].(time.Duration)
	if initialTTL == 0 {
		t.Fatal("expected test role to have a nonzero TTL")
	}

	resp, err = callBackend(testRolePath, logical.UpdateOperation, map[string]interface{}{
		"name":            testRoleName,
		"username_prefix": "updated-prefix",
	}, b, cfg)
	updatedData := requireResponseData(t, "update role without TTL", resp, err)

	if got := updatedData["ttl"].(time.Duration); got != initialTTL {
		t.Errorf("ttl = %s, want unchanged TTL %s", got, initialTTL)
	}
}

// TestUpdateRoleNonExistent tests updateRole when role doesn't exist (should create it)
func TestUpdateRoleNonExistent(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	writeConfig(validPayload, b, cfg)

	pl := testRolePayload("new-role-via-update")
	pl["username_prefix"] = "updatetest"
	resp, err := callBackend("roles/new-role-via-update", logical.UpdateOperation, pl, b, cfg)
	requireResponseData(t, "update (create) role", resp, err)

	// Verify role was created
	resp, err = callBackend("roles/new-role-via-update", logical.ReadOperation, b, cfg)
	requireResponseData(t, "read role new-role-via-update", resp, err)
}

// TestUpdateRoleVpn tests updating the VPN field
func TestUpdateRoleVpn(t *testing.T) {
	newVpn := "othervpn"
	_, _, resp := updateTestRole(t, "Update VPN", map[string]interface{}{
		"name": testRoleName,
		"vpn":  newVpn,
	})
	if resp.Data["vpn"] != newVpn {
		t.Fatalf("Expected vpn=%s, got %s", newVpn, resp.Data["vpn"])
	}
}

// TestUpdateRoleConfigName tests updating the config_name field
func TestUpdateRoleConfigName(t *testing.T) {
	newConfigName := "otherconfig"
	_, _, resp := updateTestRole(t, "Update config_name", map[string]interface{}{
		"name":        testRoleName,
		"config_name": newConfigName,
	})
	if resp.Data["config_name"] != newConfigName {
		t.Fatalf("Expected config_name=%s, got %s", newConfigName, resp.Data["config_name"])
	}
}

// TestUpdateRoleUsernamePrefix tests updating the username_prefix field
func TestUpdateRoleUsernamePrefix(t *testing.T) {
	newPrefix := "newprefix"
	b, cfg, _ := updateTestRole(t, "Update username_prefix", map[string]interface{}{
		"name":            testRoleName,
		"username_prefix": newPrefix,
	})

	// Verify the update
	resp, err := callBackend(testRolePath, logical.ReadOperation, b, cfg)
	requireSuccessResponse(t, "read role", resp, err)
	if resp.Data["username_prefix"].(string) != newPrefix {
		t.Fatalf("Expected username_prefix '%s', got '%s'", newPrefix, resp.Data["username_prefix"].(string))
	}
}

// TestUpdateRoleGEPO tests updating guaranteed_endpoint_permission_override
func TestUpdateRoleGEPO(t *testing.T) {
	// Update GEPO to false
	b, cfg, _ := updateTestRole(t, "Update GEPO", map[string]interface{}{
		"name": testRoleName,
		"guaranteed_endpoint_permission_override": false,
	})

	// Verify the update
	resp, err := callBackend(testRolePath, logical.ReadOperation, b, cfg)
	requireSuccessResponse(t, "read role", resp, err)
	if resp.Data["guaranteed_endpoint_permission_override"].(bool) != false {
		t.Fatal("Expected GEPO to be false after update")
	}
}

// TestUpdateRoleSubscriptionManager tests updating subscription_manager
func TestUpdateRoleSubscriptionManager(t *testing.T) {
	// Update subscription_manager to true
	b, cfg, _ := updateTestRole(t, "Update subscription_manager", map[string]interface{}{
		"name":                 testRoleName,
		"subscription_manager": true,
	})

	// Verify the update
	resp, err := callBackend(testRolePath, logical.ReadOperation, b, cfg)
	requireSuccessResponse(t, "read role", resp, err)
	if resp.Data["subscription_manager"].(bool) != true {
		t.Fatal("Expected subscription_manager to be true after update")
	}
}

// TestUpdateRoleMultipleFields tests updating multiple fields at once
func TestUpdateRoleMultipleFields(t *testing.T) {
	newPrefix := "multiupdate"
	b, cfg, _ := updateTestRole(t, "Update multiple fields", map[string]interface{}{
		"name":                 testRoleName,
		"ttl":                  100,
		"acl_profile":          aclProfile(),
		"client_profile":       clientProfile(),
		"username_prefix":      newPrefix,
		"subscription_manager": true,
		"guaranteed_endpoint_permission_override": false,
	})

	// Verify all updates
	resp, err := callBackend(testRolePath, logical.ReadOperation, b, cfg)
	requireSuccessResponse(t, "read role", resp, err)
	if resp.Data["username_prefix"].(string) != newPrefix {
		t.Fatalf("Expected username_prefix '%s', got '%s'", newPrefix, resp.Data["username_prefix"].(string))
	}
	if resp.Data["subscription_manager"].(bool) != true {
		t.Fatal("Expected subscription_manager to be true")
	}
	if resp.Data["guaranteed_endpoint_permission_override"].(bool) != false {
		t.Fatal("Expected GEPO to be false")
	}
	if resp.Data["client_profile"].(string) != clientProfile() {
		t.Fatalf("Expected client_profile '%s', got '%s'", clientProfile(), resp.Data["client_profile"].(string))
	}
}

// TestUpdateRoleACLProfile tests updating the acl_profile field to a different value
func TestUpdateRoleACLProfile(t *testing.T) {
	newACL := "other_acl_profile"
	_, _, resp := updateTestRole(t, "Update acl_profile", map[string]interface{}{
		"name":        testRoleName,
		"acl_profile": newACL,
	})
	if resp.Data["acl_profile"].(string) != newACL {
		t.Fatalf("Expected acl_profile=%s, got %s", newACL, resp.Data["acl_profile"])
	}
}

// TestFetchRoleLegacyFormat tests fetchRole with legacy Role1 format (TTL as string)
func TestFetchRoleLegacyFormat(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Store a role in the legacy format (TTL as string instead of time.Duration)
	legacyRole := map[string]interface{}{
		"Name":          "legacy-role",
		"Vpn":           testVpn(),
		"TTL":           "3600", // Legacy format: TTL as string (seconds)
		"ConfigName":    "default",
		"ACLProfile":    aclProfile(),
		"ClientProfile": clientProfile(),
	}

	putJSONEntry(t, cfg.StorageView, "roles/legacy-role", legacyRole)

	// Fetch the role - should trigger legacy format parsing
	role, err := be.fetchRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, "legacy-role")
	if err != nil {
		t.Fatalf("fetchRole failed: %v", err)
	}
	if role == nil {
		t.Fatal("fetchRole returned nil role")
	}
	if role.Name != "legacy-role" {
		t.Fatalf("Expected role name 'legacy-role', got '%s'", role.Name)
	}
	expectedTTL := time.Duration(3600) * time.Second
	if role.TTL != expectedTTL {
		t.Fatalf("Expected TTL %v, got %v", expectedTTL, role.TTL)
	}
}

// TestFetchRoleInvalidJSON tests fetchRole with invalid JSON that fails both decoders
func TestFetchRoleInvalidJSON(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Store invalid JSON directly in storage
	putRawEntry(t, cfg.StorageView, "roles/invalid-role", "{invalid json")

	// Fetch should fail with decode error
	_, err := be.fetchRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, "invalid-role")
	if err == nil {
		t.Fatal("Expected error for invalid JSON, got nil")
	}
}

// TestFetchRoleInvalidTTL tests fetchRole with legacy format but invalid TTL string
func TestFetchRoleInvalidTTL(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Store a role in legacy format with invalid TTL
	legacyRole := map[string]interface{}{
		"Name":          "invalid-ttl-role",
		"Vpn":           testVpn(),
		"TTL":           "not-a-number", // Invalid TTL string
		"ConfigName":    "default",
		"ACLProfile":    aclProfile(),
		"ClientProfile": clientProfile(),
	}

	putJSONEntry(t, cfg.StorageView, "roles/invalid-ttl-role", legacyRole)

	// Fetch should fail with parse duration error
	_, err := be.fetchRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, "invalid-ttl-role")
	if err == nil {
		t.Fatal("Expected error for invalid TTL, got nil")
	}
}

// TestFetchRoleNotFound tests fetchRole when role doesn't exist
func TestFetchRoleNotFound(t *testing.T) {
	be, cfg := getTypedBackend(t)

	// Fetch non-existent role
	role, err := be.fetchRole(context.Background(), &logical.Request{Storage: cfg.StorageView}, "non-existent-role")
	if err != nil {
		t.Fatalf("fetchRole returned error for non-existent role: %v", err)
	}
	if role != nil {
		t.Fatal("Expected nil role for non-existent role, got non-nil")
	}
}
