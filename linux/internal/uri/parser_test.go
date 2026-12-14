package uri

import "testing"

func TestParseWithSpaceAfterQuestionMark(t *testing.T) {
	p, err := Parse("pingtunnel://203.0.113.10? lport=1080&mode=vpn&key=123456")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.ServerHost != "203.0.113.10" {
		t.Fatalf("ServerHost = %q", p.ServerHost)
	}
	if p.LocalPort != 1080 {
		t.Fatalf("LocalPort = %d", p.LocalPort)
	}
	if p.Mode != ModeVPN {
		t.Fatalf("Mode = %q", p.Mode)
	}
	if p.ProtocolVersion != ProtoV2 {
		t.Fatalf("ProtocolVersion = %q", p.ProtocolVersion)
	}
	if p.Key == nil || *p.Key != 123456 {
		t.Fatalf("Key = %v", p.Key)
	}
}

func TestParseEncryptedAndRoundTrip(t *testing.T) {
	raw := "pingtunnel://vpn.example.com?encrypt=aes256&encrypt_key=my-secret-key&mode=proxy&lport=2080&dns=9.9.9.9#My%20Node"
	p, err := Parse(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.Name != "My Node" || p.LocalPort != 2080 || p.EncryptMode != "aes256" || p.EncryptKey != "my-secret-key" || p.DNSServers != "9.9.9.9" {
		t.Fatalf("unexpected parsed profile: %+v", p)
	}

	serialized := ToURI(p)
	reparsed, err := Parse(serialized)
	if err != nil {
		t.Fatalf("round-trip parse failed (%s): %v", serialized, err)
	}
	if reparsed.ServerHost != p.ServerHost || reparsed.EncryptMode != p.EncryptMode || reparsed.EncryptKey != p.EncryptKey || reparsed.Name != p.Name {
		t.Fatalf("round-trip mismatch: %+v vs %+v", reparsed, p)
	}
}

func TestParseV3Password(t *testing.T) {
	p, err := Parse("pingtunnel://198.51.100.5?password=StrongPass99&encrypt=chacha20&mode=system_proxy&lport=1085")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.ProtocolVersion != ProtoV3 || p.Mode != ModeSystemProxy || p.EncryptKey != "StrongPass99" || p.EncryptMode != "chacha20" {
		t.Fatalf("unexpected v3 profile: %+v", p)
	}
}

func TestRejectInvalidURIs(t *testing.T) {
	cases := []string{
		"",
		"http://203.0.113.10",
		"pingtunnel://203.0.113.10?mode=vpn",
		"pingtunnel://203.0.113.10?key=abc",
		"pingtunnel://203.0.113.10?encrypt=aes256",
	}
	for _, tc := range cases {
		if _, err := Parse(tc); err == nil {
			t.Errorf("expected error for %q, got nil", tc)
		}
	}
}
