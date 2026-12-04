package solace

import (
	"testing"
)

const (
	firstPassword  = "fubar"
	secondPassword = "fubaz"
)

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
