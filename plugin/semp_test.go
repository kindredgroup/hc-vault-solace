package solace

import (
	"strings"
	"testing"

	log "github.com/hashicorp/go-hclog"
	logical "github.com/hashicorp/vault/sdk/logical"
)

func TestGetClientFail(t *testing.T) {
	cfg := &solaceConfig{
		SolaceHost: "does.not.exist, another.fake.host",
	}
	cl, err := getClient(cfg, log.Default())
	if cl != nil {
		t.Error("non-existing host: got back client")
	}
	if err == nil {
		t.Error("non-existing host: expected an error")
	}
}

func TestGetClient(t *testing.T) {
	b, cfg := getBackend(t)
	validPayload := getValidPayload()
	// Use two hosts to test failover logic - first is a fake port, second is the real container
	validPayload["host"] = "localhost:9999," + solaceHost
	err := writeConfig(validPayload, b, cfg)
	if err != nil {
		t.Error(err)
	}
	createRole(b, cfg)
	userPath := "user/" + testUser
	// We expect CallBackend() to fail if something goes wrong with the SEMP client configuration
	resp, err := callBackend(userPath, logical.CreateOperation, getUserPayload(), b, cfg)
	if err != nil {
		t.Error(err)
	}
	if resp == nil {
		t.Fatal("No response!")
	}
	if resp.IsError() {
		t.Fatal(resp.Error())
	}

	// Cleanup
	_, err = callBackend(userPath, logical.DeleteOperation, getUserPayload(), b, cfg)
	if err != nil {
		t.Error(err)
	}

}

func activeTestConfig() *solaceConfig {
	return &solaceConfig{
		SolaceHost: solaceHost,
		SolacePath: "",
		SolaceUser: basicAuthUser(),
		SolacePwd:  basicAuthPwd(),
		DisableTLS: true,
	}
}

func TestIsActiveReturnsTrueForPrimaryBroker(t *testing.T) {
	cfg := activeTestConfig()
	b, _ := getBackend(t)
	if !isActive(cfg.SolaceHost, cfg, b.Logger()) {
		t.Fatal("Message spool is not enabled?")
	}
}

func TestIsActiveReturnsFalseForLocalhost(t *testing.T) {
	cfg := activeTestConfig()
	cfg.DisableTLS = false
	cfg.SolaceHost = "localhost"
	b, _ := getBackend(t)
	if isActive(cfg.SolaceHost, cfg, b.Logger()) {
		t.Fatal("This should have failed on local dev env")
	}
}

func TestIsActiveReturnsFalseWithoutHost(t *testing.T) {
	cfg := activeTestConfig()
	cfg.DisableTLS = false
	cfg.SolaceHost = ""
	b, _ := getBackend(t)
	if isActive(cfg.SolaceHost, cfg, b.Logger()) {
		t.Fatal("No host, should have failed")
	}
}

func TestGetSchemeAndSchemes(t *testing.T) {
	tests := []struct {
		name        string
		disableTLS  bool
		wantScheme  string
		wantSchemes []string
	}{
		{
			name:        "TLS enabled",
			disableTLS:  false,
			wantScheme:  "https",
			wantSchemes: []string{"http", "https"},
		},
		{
			name:        "TLS disabled",
			disableTLS:  true,
			wantScheme:  "http",
			wantSchemes: []string{"http"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &solaceConfig{DisableTLS: tt.disableTLS}
			gotSchemes := getSchemes(cfg)
			if len(gotSchemes) != len(tt.wantSchemes) {
				t.Errorf("getSchemes() = %v, want %v", gotSchemes, tt.wantSchemes)
				return
			}
			for i, scheme := range gotSchemes {
				if scheme != tt.wantSchemes[i] {
					t.Errorf("getSchemes()[%d] = %v, want %v", i, scheme, tt.wantSchemes[i])
				}
			}
			if gotScheme := getScheme(cfg); gotScheme != tt.wantScheme {
				t.Errorf("getScheme() = %v, want %v", gotScheme, tt.wantScheme)
			}
		})
	}
}

func TestParseConfigStatus(t *testing.T) {
	tests := []struct {
		name      string
		xmlData   string
		want      bool
		wantErr   bool
		errSubstr string
	}{
		{
			name: "primary broker",
			xmlData: `<?xml version="1.0"?>
				<rpc-reply>
					<rpc>
						<show>
							<message-spool>
								<config-status>Enabled (Primary)</config-status>
							</message-spool>
						</show>
					</rpc>
				</rpc-reply>`,
			want:    true,
			wantErr: false,
		},
		{
			name: "standby broker",
			xmlData: `<?xml version="1.0"?>
				<rpc-reply>
					<rpc>
						<show>
							<message-spool>
								<config-status>Enabled (Standby)</config-status>
							</message-spool>
						</show>
					</rpc>
				</rpc-reply>`,
			want:    false,
			wantErr: false,
		},
		{
			name:      "empty XML",
			xmlData:   `<?xml version="1.0"?><rpc-reply></rpc-reply>`,
			want:      false,
			wantErr:   true,
			errSubstr: "config-status not found",
		},
		{
			name:      "invalid XML",
			xmlData:   `not valid xml`,
			want:      false,
			wantErr:   true,
			errSubstr: "error parsing XML",
		},
		{
			name:      "empty input",
			xmlData:   ``,
			want:      false,
			wantErr:   true,
			errSubstr: "error parsing XML",
		},
		{
			name: "missing config-status key",
			xmlData: `<?xml version="1.0"?>
				<rpc-reply>
					<rpc>
						<show>
							<message-spool>
								<other-key>some value</other-key>
							</message-spool>
						</show>
					</rpc>
				</rpc-reply>`,
			want:      false,
			wantErr:   true,
			errSubstr: "config-status not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseConfigStatus([]byte(tt.xmlData))
			if tt.wantErr {
				if err == nil {
					t.Errorf("parseConfigStatus() expected error containing %q, got nil", tt.errSubstr)
					return
				}
				if tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
					t.Errorf("parseConfigStatus() error = %v, want error containing %q", err, tt.errSubstr)
				}
				return
			}
			if err != nil {
				t.Errorf("parseConfigStatus() unexpected error = %v", err)
				return
			}
			if got != tt.want {
				t.Errorf("parseConfigStatus() = %v, want %v", got, tt.want)
			}
		})
	}
}
