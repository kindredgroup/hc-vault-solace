package solace

import (
	"testing"
)

func TestRole(t *testing.T) {
	be, _ := getTypedBackend(t)
	data := map[string]interface{}{
		"name": testRoleName,
		"vpn":  testVpn(),
	}
	input := roleData(be, data)
	rl, err := data2role(input)
	if err != nil {
		t.Log(err)
		t.Fatal("Correct input failed")
	}
	if rl.Vpn != testVpn() {
		t.Fatal("Vpn names differ: sent " + testVpn() + ", received" + rl.Vpn)
	}

	input.Raw["name"] = nil
	_, err = data2role(input)
	if err == nil {
		t.Fatal("Zero-length role name is ok!")
	}

	delete(input.Raw, "name")
	_, err = data2role(input)
	if err == nil {
		t.Fatal("Missing role name is ok!")
	}
}
