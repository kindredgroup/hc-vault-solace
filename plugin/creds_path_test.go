package solace

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	httptransport "github.com/go-openapi/runtime/client"
	"github.com/hashicorp/vault/sdk/framework"
	logical "github.com/hashicorp/vault/sdk/logical"
	"kindredgroup.com/solace-plugin/gen/solaceapi/all"
)

const (
	userPrefix = "testuser"
)

var rotateTestCredsPath = "creds/" + testRoleName

func requireStorageFailure(t *testing.T, resp *logical.Response, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "simulated Get failure") {
		t.Fatalf("error = %v, want simulated Get failure", err)
	}
	if resp != nil {
		t.Fatalf("expected nil response, got %v", resp)
	}
}

// revokeSecret is the minimal secret Vault needs to route a revoke request to this backend.
func revokeSecret() *logical.Secret {
	return &logical.Secret{InternalData: map[string]interface{}{"secret_type": SecretType}}
}

func revokeTestCreds(b logical.Backend, cfg *logical.BackendConfig, payload map[string]interface{}, secret *logical.Secret) (*logical.Response, error) {
	return callBackend("creds/", logical.RevokeOperation, payload, b, cfg, secret)
}

func rotateCredsWithStorage(be *backend, storage logical.Storage, raw map[string]interface{}) (*logical.Response, error) {
	req := &logical.Request{Operation: logical.ReadOperation, Path: rotateTestCredsPath, Storage: storage}
	return be.rotateCreds(context.Background(), req, &framework.FieldData{Raw: raw, Schema: be.pathCreds().Fields})
}

func revokeCredsWithStorage(be *backend, storage logical.Storage, raw map[string]interface{}) (*logical.Response, error) {
	req := &logical.Request{Operation: logical.RevokeOperation, Path: "creds/", Storage: storage, Secret: revokeSecret()}
	return be.revokeCreds(context.Background(), req, &framework.FieldData{Raw: raw, Schema: be.secretCreds().Fields})
}

func writeSEMPTestConfig(t *testing.T, storage logical.Storage, host string) {
	t.Helper()
	putJSONEntry(t, storage, configStorageKey("default"), &solaceConfig{
		Name:       "default",
		SolaceHost: host,
		SolacePath: SolacePrefix,
		SolaceUser: "test-user",
		SolacePwd:  "test-password",
		DisableTLS: true,
	})
}

func rotateTestCreds(t *testing.T, b logical.Backend, cfg *logical.BackendConfig, payload map[string]interface{}) (string, func()) {
	t.Helper()

	resp, err := createRole(b, cfg)
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	if resp.IsError() {
		t.Fatalf("create role: %v", resp.Error())
	}
	resp, err = callBackend(rotateTestCredsPath, logical.ReadOperation, payload, b, cfg)
	if err != nil {
		t.Fatalf("rotate credentials: %v", err)
	}
	if resp.IsError() {
		t.Fatalf("rotate credentials: %v", resp.Error())
	}
	if resp == nil || resp.Secret == nil {
		t.Fatal("rotate credentials: missing secret")
	}
	username, ok := resp.Data["username"].(string)
	if !ok || username == "" {
		t.Fatal("rotate credentials: missing username")
	}
	secret := resp.Secret
	return username, func() {
		t.Helper()
		resp, err := revokeTestCreds(b, cfg, map[string]interface{}{"username": username, "role": testRoleName}, secret)
		if err != nil {
			t.Fatalf("revoke %q: %v", username, err)
		}
		if resp.IsError() {
			t.Fatalf("revoke %q: %v", username, resp.Error())
		}
	}
}

func rotatedTestUserData(t *testing.T) map[string]interface{} {
	t.Helper()
	b, cfg := getBackend(t)
	username, revoke := rotateTestCreds(t, b, cfg, nil)
	t.Cleanup(revoke)
	return readTestUser(t, b, cfg, username)
}

func TestRotateCredsUsesRoleUsernamePrefix(t *testing.T) {
	b, cfg := getBackend(t)
	username, revoke := rotateTestCreds(t, b, cfg, nil)
	t.Cleanup(revoke)

	if want := testUserPrefix + "-"; !strings.HasPrefix(username, want) {
		t.Errorf("username %q does not start with %q", username, want)
	}
}

func TestRotateCredsUsesRequestUsernamePrefix(t *testing.T) {
	b, cfg := getBackend(t)
	username, revoke := rotateTestCreds(t, b, cfg, map[string]interface{}{"prefix": userPrefix})
	t.Cleanup(revoke)

	if want := userPrefix + "-"; !strings.HasPrefix(username, want) {
		t.Errorf("username %q does not start with %q", username, want)
	}
}

func TestRotateCredsAppliesRoleACLProfile(t *testing.T) {
	if got, want := rotatedTestUserData(t)["acl_profile"], aclProfile(); got != want {
		t.Errorf("acl_profile = %v, want %q", got, want)
	}
}

func TestRotateCredsUsesDefaultClientProfile(t *testing.T) {
	if got := rotatedTestUserData(t)["client_profile"]; got != "default" {
		t.Errorf("client_profile = %v, want default", got)
	}
}

func TestRotateCredsSetsGuaranteedEndpointPermissionOverride(t *testing.T) {
	if got := rotatedTestUserData(t)["guaranteed_endpoint_permission_override"]; got != guaranteedEndpointPermissionOverride {
		t.Errorf("guaranteed_endpoint_permission_override = %v, want %t", got, guaranteedEndpointPermissionOverride)
	}
}

func TestRevokeCredsRemovesRotatedUser(t *testing.T) {
	b, cfg := getBackend(t)
	username, revoke := rotateTestCreds(t, b, cfg, nil)
	revoke()

	if solaceUserExists(t, b, username) {
		t.Errorf("revoked user %q still exists in Solace", username)
	}
}

// solaceUserExists queries SEMP directly so the check does not depend on the plugin's own read path.
func solaceUserExists(t *testing.T, b logical.Backend, username string) bool {
	t.Helper()
	client, err := getClient(&solaceConfig{SolaceHost: solaceHost, SolacePath: SolacePrefix, DisableTLS: true}, b.Logger())
	if err != nil {
		t.Fatal(err)
	}
	params := all.NewGetMsgVpnClientUsernamesParams()
	params.MsgVpnName = testVpn()
	params.Where = []string{"clientUsername==" + username}
	users, err := client.GetMsgVpnClientUsernames(params, httptransport.BasicAuth(basicAuthUser(), basicAuthPwd()))
	if err != nil {
		t.Fatalf("look up user %q: %v", username, err)
	}
	return len(users.Payload.Data) != 0
}

// renewTestSecret mimics the secret Vault core passes back on lease renewal.
func renewTestSecret(username string) *logical.Secret {
	return &logical.Secret{InternalData: map[string]interface{}{
		"secret_type": SecretType,
		"username":    username,
		"role":        testRoleName,
	}}
}

func TestRenewCredsExtendsLeaseWithoutCreatingUser(t *testing.T) {
	var sempCalls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&sempCalls, 1)
		http.Error(w, "unexpected SEMP call during renew", http.StatusInternalServerError)
	}))
	defer server.Close()

	be, cfg := getTypedBackend(t)
	createTestRole(t, be, cfg)
	writeSEMPTestConfig(t, cfg.StorageView, strings.TrimPrefix(server.URL, "http://"))

	const username = "existing-user"
	resp, err := callBackend("creds/"+testRoleName, logical.RenewOperation,
		map[string]interface{}{"username": username, "role": testRoleName}, be, cfg, renewTestSecret(username))
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if resp == nil || resp.Secret == nil {
		t.Fatal("renew: missing secret in response")
	}
	if got := resp.Secret.InternalData["username"]; got != username {
		t.Errorf("renew changed tracked username to %v, want %q", got, username)
	}
	if resp.Secret.TTL <= 0 {
		t.Errorf("renew TTL = %v, want > 0", resp.Secret.TTL)
	}
	if calls := atomic.LoadInt32(&sempCalls); calls != 0 {
		t.Errorf("renew made %d SEMP calls, want 0", calls)
	}
}

func TestRenewCredsRoleNotFound(t *testing.T) {
	be, cfg := getTypedBackend(t)
	resp, err := callBackend("creds/"+testRoleName, logical.RenewOperation,
		map[string]interface{}{}, be, cfg, renewTestSecret("existing-user"))
	requireErrorResponse(t, resp, err, "role not found")
}

func TestRotateCredsMissingRole(t *testing.T) {
	be, cfg := getTypedBackend(t)
	resp, err := rotateCredsWithStorage(be, cfg.StorageView, map[string]interface{}{})
	requireErrorResponse(t, resp, err, "role name is required")
}

func TestRotateCredsRoleNotFound(t *testing.T) {
	b, cfg := getBackend(t)
	resp, err := callBackend("creds/nonexistent-role", logical.ReadOperation, map[string]interface{}{"role": "nonexistent-role"}, b, cfg)
	requireErrorResponse(t, resp, err, "role not found")
}

func TestRotateCredsFetchRoleError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	storage := &errorStorage{Storage: cfg.StorageView, failGet: true}
	resp, err := rotateCredsWithStorage(be, storage, map[string]interface{}{"role": testRoleName})
	requireStorageFailure(t, resp, err)
}

func TestRotateCredsFetchConfigError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	createRole(be, cfg)
	storage := &selectiveErrorStorage{Storage: cfg.StorageView, failGetPrefix: confStoragePrefix}
	resp, err := rotateCredsWithStorage(be, storage, map[string]interface{}{"role": testRoleName})
	requireStorageFailure(t, resp, err)
}

func TestRotateCredsPropagatesCreateUserError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "simulated SEMP failure", http.StatusInternalServerError)
	}))
	defer server.Close()

	be, cfg := getTypedBackend(t)
	createTestRole(t, be, cfg)
	writeSEMPTestConfig(t, cfg.StorageView, strings.TrimPrefix(server.URL, "http://"))

	resp, err := rotateCredsWithStorage(be, cfg.StorageView, map[string]interface{}{"role": testRoleName})
	if err == nil {
		t.Fatal("rotateCreds() error = nil, want create-user SEMP failure")
	}
	if resp != nil {
		t.Fatalf("rotateCreds() response = %v, want nil", resp)
	}
}

func TestCredentialOperationsRejectMissingConfig(t *testing.T) {
	tests := []struct {
		name string
		call func(*backend, logical.Storage) (*logical.Response, error)
	}{
		{
			name: "rotate",
			call: func(be *backend, storage logical.Storage) (*logical.Response, error) {
				return rotateCredsWithStorage(be, storage, map[string]interface{}{"role": testRoleName})
			},
		},
		{
			name: "revoke",
			call: func(be *backend, storage logical.Storage) (*logical.Response, error) {
				return revokeCredsWithStorage(be, storage, map[string]interface{}{
					"username": testUser,
					"role":     testRoleName,
				})
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			be, cfg := getTypedBackend(t)
			createTestRole(t, be, cfg)
			if err := cfg.StorageView.Delete(context.Background(), configStorageKey("default")); err != nil {
				t.Fatal(err)
			}

			resp, err := tt.call(be, cfg.StorageView)
			requireErrorResponse(t, resp, err, "config not found")
		})
	}
}

// TestRevokeCredsPrefersSecretInternalData ensures revocation deletes the user
// recorded in the lease's internal data, not whatever arrives in request data.
func TestRevokeCredsPrefersSecretInternalData(t *testing.T) {
	var mu sync.Mutex
	var deleted []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			mu.Lock()
			deleted = append(deleted, r.URL.Path)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"meta":{"responseCode":200}}`))
	}))
	defer server.Close()

	be, cfg := getTypedBackend(t)
	createTestRole(t, be, cfg)
	writeSEMPTestConfig(t, cfg.StorageView, strings.TrimPrefix(server.URL, "http://"))

	secret := &logical.Secret{InternalData: map[string]interface{}{
		"secret_type": SecretType,
		"username":    "internal-user",
		"role":        testRoleName,
	}}
	req := &logical.Request{Operation: logical.RevokeOperation, Path: "creds/", Storage: cfg.StorageView, Secret: secret}
	_, err := be.revokeCreds(context.Background(), req, &framework.FieldData{
		Raw:    map[string]interface{}{"username": "stale-user", "role": testRoleName},
		Schema: be.secretCreds().Fields,
	})
	if err != nil {
		t.Fatalf("revokeCreds: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(deleted) != 1 || !strings.Contains(deleted[0], "internal-user") {
		t.Errorf("deleted paths = %v, want exactly one delete of internal-user", deleted)
	}
}

func TestRevokeCredsMissingUsername(t *testing.T) {
	b, cfg := getBackend(t)
	resp, err := revokeTestCreds(b, cfg, map[string]interface{}{"role": testRoleName}, revokeSecret())
	requireErrorResponse(t, resp, err, "username is required")
}

func TestRevokeCredsMissingRole(t *testing.T) {
	b, cfg := getBackend(t)
	resp, err := revokeTestCreds(b, cfg, map[string]interface{}{"username": testUser}, revokeSecret())
	requireErrorResponse(t, resp, err, "role is required")
}

func TestRevokeCredsRoleNotFound(t *testing.T) {
	b, cfg := getBackend(t)
	resp, err := revokeTestCreds(b, cfg, map[string]interface{}{"username": testUser, "role": "nonexistent-role"}, revokeSecret())
	requireErrorResponse(t, resp, err, "role not found")
}

func TestRevokeCredsFetchRoleError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	storage := &errorStorage{Storage: cfg.StorageView, failGet: true}
	resp, err := revokeCredsWithStorage(be, storage, map[string]interface{}{"username": testUser, "role": testRoleName})
	requireStorageFailure(t, resp, err)
}

func TestRevokeCredsFetchConfigError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	createRole(be, cfg)
	storage := &selectiveErrorStorage{Storage: cfg.StorageView, failGetPrefix: confStoragePrefix}
	resp, err := revokeCredsWithStorage(be, storage, map[string]interface{}{"username": testUser, "role": testRoleName})
	requireStorageFailure(t, resp, err)
}

func TestRevokeCredsPropagatesDeleteUserError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "simulated SEMP failure", http.StatusInternalServerError)
	}))
	defer server.Close()

	be, cfg := getTypedBackend(t)
	createTestRole(t, be, cfg)
	writeSEMPTestConfig(t, cfg.StorageView, strings.TrimPrefix(server.URL, "http://"))

	resp, err := revokeCredsWithStorage(be, cfg.StorageView, map[string]interface{}{
		"username": testUser,
		"role":     testRoleName,
	})
	if err == nil {
		t.Fatal("revokeCreds() error = nil, want delete-user SEMP failure")
	}
	if resp != nil {
		t.Fatalf("revokeCreds() response = %v, want nil", resp)
	}
}

// selectiveErrorStorage fails Get only for keys with a specific prefix
type selectiveErrorStorage struct {
	logical.Storage
	failGetPrefix string
}

func (s *selectiveErrorStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	if strings.HasPrefix(key, s.failGetPrefix) {
		return nil, fmt.Errorf("simulated Get failure")
	}
	return s.Storage.Get(ctx, key)
}
