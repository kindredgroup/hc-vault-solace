package solace

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	hclog "github.com/hashicorp/go-hclog"
	"github.com/hashicorp/vault/sdk/framework"
	logical "github.com/hashicorp/vault/sdk/logical"
)

func getValidPayload() map[string]interface{} {
	return map[string]interface{}{
		"name":        configPath,
		"host":        solaceHost,
		"username":    basicAuthUser(),
		"password":    basicAuthPwd(),
		"disable_tls": true,
	}
}

func getInvalidPayload() map[string]interface{} {
	return map[string]interface{}{
		"host":     solaceHost,
		"password": basicAuthPwd(),
	}
}

var namePayload = map[string]interface{}{
	"name": configPath,
}

const (
	wrongConfig = "does not exist"
	mangledPwd  = "***"
)

var configName = strings.Split(configPath, "/")[1]

func configData(be *backend, raw map[string]interface{}) *framework.FieldData {
	return &framework.FieldData{Raw: raw, Schema: be.pathSolaceConfig().Fields}
}

// TestConfigOperationsDoNotLogPassword ensures the Solace admin password never
// reaches the Vault server log, even at trace level.
func TestConfigOperationsDoNotLogPassword(t *testing.T) {
	const secretPwd = "sup3r-secret-log-pwd"

	var buf bytes.Buffer
	cf := logical.TestBackendConfig()
	cf.StorageView = new(logical.InmemStorage)
	cf.Logger = hclog.New(&hclog.LoggerOptions{Output: &buf, Level: hclog.Trace})
	cf.System = &logical.StaticSystemView{}
	b, err := Factory(context.Background(), cf)
	if err != nil {
		t.Fatal(err)
	}

	payload := map[string]interface{}{
		"name":        configName,
		"host":        "broker.example",
		"username":    "admin-user",
		"password":    secretPwd,
		"disable_tls": true,
	}
	for _, op := range []logical.Operation{logical.CreateOperation, logical.UpdateOperation, logical.ReadOperation} {
		resp, err := b.HandleRequest(context.Background(), &logical.Request{
			Operation: op,
			Path:      configPath,
			Data:      payload,
			Storage:   cf.StorageView,
		})
		requireSuccessResponse(t, string(op), resp, err)
	}

	if logs := buf.String(); strings.Contains(logs, secretPwd) {
		t.Fatalf("password leaked into logs:\n%s", logs)
	}
}

func TestListConfigs(t *testing.T) {
	b, cfg := getBackend(t)
	writeConfig(getValidPayload(), b, cfg)
	if !fetchAndCheckOne(t, b, cfg, "configs/", configName) {
		t.Fatal("Config not found: " + configName)
	}
	if fetchAndCheckOne(t, b, cfg, "configs/", wrongConfig) {
		t.Fatal("Config non-existing config found: " + wrongConfig)
	}
}

func TestListConfigsStorageError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	failStore := &errorStorage{Storage: cfg.StorageView, failList: true}
	_, err := be.listConfigs(context.Background(), &logical.Request{Storage: failStore}, nil)
	if err == nil {
		t.Fatal("Expected error from storage List failure, got nil")
	}
}

// TestReadConfigEmptyName exercises the len(cfg.Name) == 0 guard in readConfig.
func TestReadConfigEmptyName(t *testing.T) {
	be, cfg := getTypedBackend(t)

	putJSONEntry(t, cfg.StorageView, confStoragePrefix+"/emptyname", &solaceConfig{})

	resp, err := be.readConfig(context.Background(), &logical.Request{Storage: cfg.StorageView}, configData(be, map[string]interface{}{"name": "emptyname"}))
	if err != nil {
		t.Fatal(err)
	}
	if resp != nil {
		t.Fatal("Expected nil response for config with empty name")
	}
}

func TestConfigRead(t *testing.T) {
	resp, err := callBackend(configPath, logical.ReadOperation)
	if err != nil {
		t.Fatal(err)
	}
	if resp.IsError() {
		t.Fatal(resp.Error())
	}
	if resp != nil {
		t.Log(resp)
		t.Fatal("Got response, expected nil!")
	}
}

func TestUnknownRead(t *testing.T) {
	_, err := callBackend(wrongConfig, logical.ReadOperation, nil)
	if err == nil {
		t.Fatal(err)
	} else {
		t.Log(err)
	}
}

func writeConfig(payload map[string]interface{}, b logical.Backend, cfg *logical.BackendConfig) error {
	resp, err := callBackend(configPath, logical.CreateOperation, payload, b, cfg)
	if resp.IsError() {
		return resp.Error()
	}
	return err
}

func updateConfig(payload map[string]interface{}, b logical.Backend, cfg *logical.BackendConfig) error {
	resp, err := callBackend(configPath, logical.UpdateOperation, payload, b, cfg)
	if resp.IsError() {
		return resp.Error()
	}
	return err
}

func TestWriteConfig(t *testing.T) {
	newConfigTester(t, writeConfig)
}

// Vault CLI uses logical.UpdateOperation when writing a new config.
func TestUpdateNewConfig(t *testing.T) {
	newConfigTester(t, updateConfig)
}

func newConfigTester(t *testing.T, creater func(payload map[string]interface{}, b logical.Backend, cfg *logical.BackendConfig) error) {
	b, cfg := getBackend(t)
	if err := creater(getValidPayload(), b, cfg); err != nil {
		t.Fatal(err)
	}

	resp, err := callBackend(configPath, logical.ReadOperation, namePayload, b, cfg)
	conf := requireResponseData(t, "read config", resp, err)
	t.Log(conf)
	if conf["name"] != configName {
		t.Fatal("Got name = " + conf["name"].(string) + ", need " + configPath)
	}
	if conf["solace_host"] != solaceHost {
		t.Fatal("Got host = " + conf["solace_host"].(string) + ", need " + solaceHost)
	}
	if conf["solace_user"].(string) != basicAuthUser() {
		t.Fatal("Got username = " + conf["solace_user"].(string) + ", need " + basicAuthUser())
	}
	if conf["solace_pwd"].(string) != mangledPwd {
		t.Fatal("Got password = " + conf["solace_pwd"].(string) + ", need " + basicAuthPwd())
	}
	if conf["solace_path"].(string) != SolacePrefix {
		t.Fatal("Got path = " + conf["solace_path"].(string) + ", need " + SolacePrefix)
	}
}

func TestWriteJunkConfig(t *testing.T) {
	b, cfg := getBackend(t)
	if err := writeConfig(getInvalidPayload(), b, cfg); err == nil {
		t.Fatal("Writing junk config succeeded")
	}
}

func createConfigDirect(t *testing.T, raw map[string]interface{}) (*logical.Response, error) {
	t.Helper()
	be, cfg := getTypedBackend(t)
	return be.createConfig(context.Background(), &logical.Request{Storage: cfg.StorageView}, configData(be, raw))
}

func TestCreateConfigMissingRequiredField(t *testing.T) {
	cases := []struct {
		field   string
		payload map[string]interface{}
	}{
		{"name", map[string]interface{}{"host": solaceHost, "username": basicAuthUser(), "password": basicAuthPwd()}},
		{"host", map[string]interface{}{"name": configName, "username": basicAuthUser(), "password": basicAuthPwd()}},
		{"password", map[string]interface{}{"name": configName, "host": solaceHost, "username": basicAuthUser()}},
	}
	for _, tc := range cases {
		t.Run("missing_"+tc.field, func(t *testing.T) {
			resp, err := createConfigDirect(t, tc.payload)
			requireAnyErrorResponse(t, resp, err)
		})
	}
}

func TestCreateConfigPersistFailure(t *testing.T) {
	be, cfg := getTypedBackend(t)
	failStore := &errorStorage{Storage: cfg.StorageView, failPut: true}
	raw := map[string]interface{}{
		"name":        configName,
		"host":        solaceHost,
		"username":    basicAuthUser(),
		"password":    basicAuthPwd(),
		"disable_tls": true,
	}
	resp, err := be.createConfig(context.Background(), &logical.Request{Storage: failStore}, configData(be, raw))
	requireAnyErrorResponse(t, resp, err)
}

func TestUpdateConfig(t *testing.T) {
	updatedUser := "vaultadmin"

	b, cfg := getBackend(t)
	if err := writeConfig(getValidPayload(), b, cfg); err != nil {
		t.Fatal(err)
	}
	if err := updateConfig(map[string]interface{}{"name": configPath, "username": updatedUser}, b, cfg); err != nil {
		t.Fatal(err)
	}

	resp, err := callBackend(configPath, logical.ReadOperation, namePayload, b, cfg)
	data := requireResponseData(t, "read config", resp, err)
	if data["solace_user"] != updatedUser {
		t.Fatal("Got user = " + data["solace_user"].(string) + ", need " + updatedUser)
	}
}

// TestConcurrentConfigUpdatesPreserveBothChanges verifies the whole
// read-modify-write cycle of updateConfig is atomic: two concurrent updates
// of different fields on the same config must both survive.
func TestConcurrentConfigUpdatesPreserveBothChanges(t *testing.T) {
	be, cfg := getTypedBackend(t)
	putJSONEntry(t, cfg.StorageView, configStorageKey("raceconf"), &solaceConfig{
		Name:       "raceconf",
		SolaceHost: "host0",
		SolacePath: SolacePrefix,
		SolaceUser: "user0",
		SolacePwd:  "pwd0",
	})

	store := newRendezvousStorage(cfg.StorageView, 2, time.Second)
	var wg sync.WaitGroup
	update := func(raw map[string]interface{}) {
		defer wg.Done()
		resp, err := be.updateConfig(context.Background(), &logical.Request{Storage: store}, configData(be, raw))
		if err != nil {
			t.Error(err)
			return
		}
		if resp.IsError() {
			t.Error(resp.Error())
		}
	}
	wg.Add(2)
	go update(map[string]interface{}{"name": "raceconf", "username": "userA"})
	go update(map[string]interface{}{"name": "raceconf", "host": "hostB"})
	wg.Wait()

	got, err := be.fetchConfig(context.Background(), &logical.Request{Storage: cfg.StorageView}, configData(be, map[string]interface{}{"name": "raceconf"}))
	if err != nil {
		t.Fatal(err)
	}
	if got.SolaceUser != "userA" || got.SolaceHost != "hostB" {
		t.Fatalf("lost update: got user=%q host=%q, want user=%q host=%q", got.SolaceUser, got.SolaceHost, "userA", "hostB")
	}
}

func TestConfigUpdatesForDifferentKeysRunConcurrently(t *testing.T) {
	be, cfg := getTypedBackend(t)
	for _, name := range []string{"configA", "configB"} {
		putJSONEntry(t, cfg.StorageView, configStorageKey(name), &solaceConfig{
			Name:       name,
			SolaceHost: "initial",
			SolacePath: SolacePrefix,
			SolaceUser: "user",
			SolacePwd:  "password",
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
		host string
	}{
		{"configA", "hostA"},
		{"configB", "hostB"},
	} {
		update := update
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := be.updateConfig(context.Background(), &logical.Request{Storage: store}, configData(be, map[string]interface{}{
				"name": update.name, "host": update.host,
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
			t.Fatal("updates for different config keys were serialized")
		}
	}
	release()
	wg.Wait()

	for name, wantHost := range map[string]string{"configA": "hostA", "configB": "hostB"} {
		got, err := be.fetchConfig(context.Background(), &logical.Request{Storage: cfg.StorageView}, configData(be, map[string]interface{}{"name": name}))
		if err != nil {
			t.Fatal(err)
		}
		if got.SolaceHost != wantHost {
			t.Errorf("%s host = %q, want %q", name, got.SolaceHost, wantHost)
		}
	}
}

func TestUpdateConfigFetchError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	failStore := &errorStorage{Storage: cfg.StorageView, failGet: true}
	_, err := be.updateConfig(context.Background(), &logical.Request{Storage: failStore}, configData(be, map[string]interface{}{"name": configName}))
	if err == nil {
		t.Fatal("Expected error from storage Get failure, got nil")
	}
}

func TestUpdateConfigPersistFailure(t *testing.T) {
	be, cfg := getTypedBackend(t)
	if err := writeConfig(getValidPayload(), be, cfg); err != nil {
		t.Fatal(err)
	}
	failStore := &errorStorage{Storage: cfg.StorageView, failPut: true}
	resp, err := be.updateConfig(context.Background(), &logical.Request{Storage: failStore}, configData(be, map[string]interface{}{"name": configName, "username": "newuser"}))
	requireAnyErrorResponse(t, resp, err)
}

func TestDeleteConfigMissingName(t *testing.T) {
	be, cfg := getTypedBackend(t)
	resp, err := be.deleteConfig(context.Background(), &logical.Request{Storage: cfg.StorageView}, configData(be, map[string]interface{}{}))
	requireAnyErrorResponse(t, resp, err)
}

func TestDeleteConfigStorageError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	failStore := &errorStorage{Storage: cfg.StorageView, failDelete: true}
	_, err := be.deleteConfig(context.Background(), &logical.Request{Storage: failStore}, configData(be, map[string]interface{}{"name": configName}))
	if err == nil {
		t.Fatal("Expected error from storage Delete failure")
	}
}

func TestPersistConfigStorageError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	failStore := &errorStorage{Storage: cfg.StorageView, failPut: true}
	cfg2 := &solaceConfig{
		Name:       "testconfig",
		SolaceHost: "localhost:8080",
		SolaceUser: "admin",
		SolacePwd:  "admin",
		SolacePath: SolacePrefix,
	}
	if err := be.persistConfig(context.Background(), &logical.Request{Storage: failStore}, cfg2); err == nil {
		t.Fatal("Expected persistConfig to return error on storage Put failure")
	}
}

// TestFetchConfigMissingName uses an empty schema so neither "name" nor "config_name" resolves.
func TestFetchConfigMissingName(t *testing.T) {
	be, cfg := getTypedBackend(t)
	data := &framework.FieldData{
		Raw:    map[string]interface{}{},
		Schema: map[string]*framework.FieldSchema{},
	}
	_, err := be.fetchConfig(context.Background(), &logical.Request{Storage: cfg.StorageView}, data)
	if err == nil {
		t.Fatal("Expected error when name is missing, got nil")
	}
}

func TestConfExCheck(t *testing.T) {
	be, cfg := getTypedBackend(t)
	if err := writeConfig(getValidPayload(), be, cfg); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		key    string
		expect bool
	}{
		{"exists", configName, true},
		{"not_exists", "non-existent-config", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exists, err := be.confExCheck(context.Background(), &logical.Request{Storage: cfg.StorageView}, configData(be, map[string]interface{}{"name": tc.key}))
			if err != nil {
				t.Fatalf("confExCheck returned error: %v", err)
			}
			if exists != tc.expect {
				t.Fatalf("Expected exists=%v, got %v", tc.expect, exists)
			}
		})
	}
}

func TestConfExCheckReadError(t *testing.T) {
	be, cfg := getTypedBackend(t)
	putRawEntry(t, cfg.StorageView, "conf/corrupted-config", "{invalid json")
	exists, err := be.confExCheck(context.Background(), &logical.Request{Storage: cfg.StorageView}, configData(be, map[string]interface{}{"name": "corrupted-config"}))
	if err == nil {
		t.Fatal("Expected error from corrupted config, got nil")
	}
	if exists {
		t.Fatal("Expected exists to be false on error")
	}
}

func TestDeleteConfig(t *testing.T) {
	b, cfg := getBackend(t)
	if err := writeConfig(getValidPayload(), b, cfg); err != nil {
		t.Fatal(err)
	}

	if _, err := callBackend(configPath, logical.DeleteOperation, namePayload, b, cfg); err != nil {
		t.Fatal(err)
	}

	resp, err := callBackend(configPath, logical.ReadOperation, namePayload, b, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if resp.IsError() {
		t.Fatal(resp.Error())
	}
	if resp != nil {
		t.Log(resp.Data)
		t.Fatal("Got response, expected nil")
	}
}
