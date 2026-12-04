package solace

import (
	"strings"
	"testing"
)

const (
	firstPassword  = "fubar"
	secondPassword = "fubaz"
)

func TestStringDoesNotExposePassword(t *testing.T) {
	cfg := solaceConfig{
		Name:       "testConfig",
		SolaceHost: "broker.example",
		SolacePath: "/SEMP/v2",
		SolaceUser: "testUser",
		SolacePwd:  firstPassword,
		DisableTLS: true,
	}

	got := cfg.String()
	if strings.Contains(got, firstPassword) {
		t.Fatalf("String() exposes password: %q", got)
	}
	if want := "name=testConfig, solace_host=broker.example, solace_path=/SEMP/v2, solace_user=testUser, solace_pwd=, disable_tls=true"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestToData(t *testing.T) {
	cfg := solaceConfig{
		SolacePwd: firstPassword,
	}
	res := cfg.toData()
	if res["solace_pwd"] != firstPassword {
		t.Fatal("Passwords do not match")
	}

	res = cfg.toData(true)
	if res["solace_pwd"] == firstPassword {
		t.Fatal("Passwordis not mangled")
	}
}

func TestFromData(t *testing.T) {
	d := map[string]interface{}{
		"password": secondPassword,
		"name":     "testConfig",
	}

	be, _ := getTypedBackend(t)
	fd := configData(be, d)

	cfg := solaceConfig{}
	cfg.fromData(fd)
	if cfg.SolacePwd != secondPassword {
		t.Log(cfg.String())
		t.Fatal("Passwords do not match, got " + cfg.SolacePwd + ", need " + secondPassword)
	}

	// Check if merge works
	cfg = solaceConfig{
		SolacePwd: firstPassword,
	}
	cfg.fromData(fd)
	if cfg.SolacePwd != secondPassword {
		t.Fatal("Merge: passwords do not match, got " + cfg.SolacePwd + ", need " + secondPassword)
	}

}
