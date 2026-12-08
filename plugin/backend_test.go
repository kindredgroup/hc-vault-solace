package solace

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	log "github.com/hashicorp/go-hclog"
	logical "github.com/hashicorp/vault/sdk/logical"
)

// Package-level variables for test configuration (set by TestMain)
var (
	// solaceHost is dynamically set from the testcontainer
	solaceHost string
	// Test fixtures loaded from container setup
	testFixtures *TestFixtures
	// Container reference for cleanup
	testContainer *SolaceContainer
)

// Constants that don't change
const (
	solacePath   = ""
	testPassword = "changeoninstall"
	testUsername = "testCclient0"

	testUserPath = "user/testvpn0/testclient0"
	configPath   = "config/default"
	logLevel     = "info"
)

// Computed values from fixtures (set after TestMain)
func basicAuthUser() string { return testFixtures.AdminUser }
func basicAuthPwd() string  { return testFixtures.AdminPwd }
func testVpn() string       { return testFixtures.VPNName }
func aclProfile() string    { return testFixtures.ACLProfile }
func clientProfile() string { return testFixtures.ClientProfile }

// TestMain sets up the Solace testcontainer and fixtures before running tests
func TestMain(m *testing.M) {
	ctx := context.Background()

	// Check if external Solace is provided via environment variable
	// Format: SOLACE_TEST_HOST=localhost:8080
	if externalHost := os.Getenv("SOLACE_TEST_HOST"); externalHost != "" {
		solaceHost = externalHost
		testFixtures = DefaultTestFixtures()
		// For external Solace, assume fixtures already exist
		fmt.Fprintf(os.Stderr, "Using external Solace at %s\n", externalHost)
		code := m.Run()
		os.Exit(code)
	}

	// Check if Docker is available - if not, we can't run integration tests
	if SkipIfNoDocker() {
		fmt.Fprintln(os.Stderr, "Docker/Podman not available, skipping integration tests")
		fmt.Fprintln(os.Stderr, "Set SKIP_DOCKER_TESTS=1 to silence this message")
		os.Exit(0)
	}

	// Start Solace container
	var err error
	testContainer, err = StartSolaceContainer(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to start Solace container: %v\n", err)
		os.Exit(1)
	}

	// Set up dynamic connection info
	solaceHost = testContainer.Host

	// Create test fixtures (VPN, profiles, etc.)
	testFixtures, err = SetupTestFixtures(testContainer)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to setup test fixtures: %v\n", err)
		testContainer.Terminate(ctx)
		os.Exit(1)
	}

	// Run tests
	code := m.Run()

	// Cleanup
	testContainer.Terminate(ctx)

	os.Exit(code)
}

// getBackend initializes and returns test backend & config.
// Factory() can fail. Callers from tests will pass *testing.T, rest is expected to check if
// getBackend returns nil
func getBackend(vars ...interface{}) (logical.Backend, *logical.BackendConfig) {
	var t *testing.T
	if len(vars) == 1 {
		t = vars[0].(*testing.T)
	}
	cf := logical.TestBackendConfig()
	cf.StorageView = new(logical.InmemStorage)

	cf.Logger = log.Default()
	cf.Logger.SetLevel(log.LevelFromString(logLevel))

	cf.System = &logical.StaticSystemView{}
	ctx := context.Background()

	b, err := Factory(ctx, cf)
	if err != nil {
		if t != nil {
			t.Fatal(err)
		}
		log.New(&log.LoggerOptions{}).Error("Error from SolaceFactory", "error", err)
	}
	return b, cf
}

func getTypedBackend(t *testing.T) (*backend, *logical.BackendConfig) {
	t.Helper()
	b, cfg := getBackend(t)
	return b.(*backend), cfg
}

func TestFactoryNilConfig(t *testing.T) {
	_, err := Factory(context.Background(), nil)
	if err == nil {
		t.Fatal("Expected error for nil config, got nil")
	}
}

// callBackend is a helper function that calls specific paths in the plugin.
// optional vars: data: map[string]interface{}, b: logical.Backend, cfg: *logical.BackendConfig
// possible usages:
// callBackend(path, op),
// callBackend(path, op, data),
// callBackend(path, op, backend, backendConfig)
// callBackend(path, op, data, backend, backendConfig)
// callBackend(path, op, data, backend, backendConfig, secret)
func callBackend(path string, op logical.Operation, vars ...interface{}) (*logical.Response, error) {
	var b logical.Backend
	var cfg *logical.BackendConfig
	var d map[string]interface{}
	var s *logical.Secret

	if len(vars) > 4 {
		return nil, fmt.Errorf("Wrong number of arguments: %d", len(vars))
	}

	for _, v := range vars {
		switch arg := v.(type) {
		case *logical.BackendConfig:
			cfg = arg
		case logical.Backend:
			b = arg
		case map[string]interface{}:
			d = arg
		case *logical.Secret:
			s = arg
		case nil:
			d = nil
		default:
			return nil, fmt.Errorf("Wrong type of argument: %T", arg)
		}
	}
	if b == nil || cfg == nil {
		b, cfg = getBackend()
		if b == nil {
			return nil, errors.New("Backend initialization failed")
		}
	}

	return b.HandleRequest(context.Background(), &logical.Request{
		Operation: op,
		Path:      path,
		Data:      d,
		Storage:   cfg.StorageView,
		Secret:    s,
	})
}

func requireSuccessResponse(t *testing.T, action string, resp *logical.Response, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", action, err)
	}
	if resp.IsError() {
		t.Fatalf("%s: %v", action, resp.Error())
	}
}

func requireResponseData(t *testing.T, action string, resp *logical.Response, err error) map[string]interface{} {
	t.Helper()
	requireSuccessResponse(t, action, resp, err)
	if resp == nil {
		t.Fatalf("%s: missing response", action)
	}
	return resp.Data
}

func requireAnyErrorResponse(t *testing.T, resp *logical.Response, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError() {
		t.Fatalf("expected error response, got %v", resp)
	}
}

func requireErrorResponse(t *testing.T, resp *logical.Response, err error, want string) {
	t.Helper()
	requireAnyErrorResponse(t, resp, err)
	if got := resp.Error().Error(); !strings.Contains(got, want) {
		t.Fatalf("error = %q, want it to contain %q", got, want)
	}
}

// putRawEntry stores a raw value directly in storage, bypassing JSON encoding.
func putRawEntry(t *testing.T, storage logical.Storage, key, value string) {
	t.Helper()
	if err := storage.Put(context.Background(), &logical.StorageEntry{Key: key, Value: []byte(value)}); err != nil {
		t.Fatal(err)
	}
}

func putJSONEntry(t *testing.T, storage logical.Storage, key string, value interface{}) {
	t.Helper()
	entry, err := logical.StorageEntryJSON(key, value)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Put(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
}

// rendezvousStorage makes lost updates deterministic: each Get blocks until
// `parties` Gets have arrived, so concurrent read-modify-write cycles are
// forced to read the same snapshot. The timeout lets correctly serialized
// callers (second reader never arrives while the first holds a write lock)
// proceed alone.
type rendezvousStorage struct {
	logical.Storage
	timeout time.Duration

	mu      sync.Mutex
	arrived int
	parties int
	ready   chan struct{}
}

func newRendezvousStorage(s logical.Storage, parties int, timeout time.Duration) *rendezvousStorage {
	return &rendezvousStorage{Storage: s, parties: parties, timeout: timeout, ready: make(chan struct{})}
}

func (s *rendezvousStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	s.mu.Lock()
	s.arrived++
	if s.arrived == s.parties {
		close(s.ready)
	}
	s.mu.Unlock()
	select {
	case <-s.ready:
	case <-time.After(s.timeout):
	}
	return s.Storage.Get(ctx, key)
}

type gatedGetStorage struct {
	logical.Storage
	arrived chan string
	release chan struct{}
}

func (s *gatedGetStorage) Get(ctx context.Context, key string) (*logical.StorageEntry, error) {
	s.arrived <- key
	select {
	case <-s.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return s.Storage.Get(ctx, key)
}
