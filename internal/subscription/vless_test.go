package subscription

import (
	"encoding/base64"
	"testing"
)

func TestParsePayloadBase64RealityAndXHTTP(t *testing.T) {
	rawList := "" +
		"vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY123&sid=abcd&type=tcp#PaperVPN%20NL\n" +
		"vless://66666666-2222-3333-4444-555555555555@203.0.113.20:443?security=reality&sni=example.com&pbk=PUB2&type=xhttp&path=%2Fapi#PaperVPN%20XHTTP\n"

	encoded := base64.StdEncoding.EncodeToString([]byte(rawList))
	nodes, err := ParsePayload([]byte("\uFEFF" + encoded))
	if err != nil {
		t.Fatalf("ParsePayload failed: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}

	n0 := nodes[0]
	if n0.Name != "PaperVPN NL" || n0.Server != "203.0.113.10" || n0.Port != 443 {
		t.Fatalf("unexpected node 0: %+v", n0)
	}
	if n0.Security != "reality" || n0.Flow != "xtls-rprx-vision" || n0.PublicKey != "PUBKEY123" || n0.ShortID != "abcd" {
		t.Fatalf("unexpected reality params: %+v", n0)
	}
	if n0.NeedsXray {
		t.Fatal("tcp+reality+vision should be natively supported by sing-box (NeedsXray=false)")
	}

	n1 := nodes[1]
	if n1.Transport != "xhttp" || !n1.NeedsXray {
		t.Fatalf("expected xhttp transport with NeedsXray=true, got %+v", n1)
	}
}

func TestParseSingBoxJSONPayload(t *testing.T) {
	payload := `{
		"outbounds": [{
			"type": "vless",
			"tag": "Paper-DE",
			"server": "198.51.100.8",
			"server_port": 443,
			"uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			"flow": "xtls-rprx-vision",
			"tls": {
				"enabled": true,
				"server_name": "dl.google.com",
				"utls": {"fingerprint": "chrome"},
				"reality": {"enabled": true, "public_key": "PK", "short_id": "1234"}
			}
		}]
	}`
	nodes, err := ParsePayload([]byte(payload))
	if err != nil {
		t.Fatalf("ParsePayload JSON failed: %v", err)
	}
	if len(nodes) != 1 || nodes[0].Name != "Paper-DE" || nodes[0].Security != "reality" {
		t.Fatalf("unexpected parsed node: %+v", nodes)
	}
}

func TestSanitizeNodeNameStripsUUID(t *testing.T) {
	uuid := "11111111-2222-3333-4444-555555555555"

	// Case 1: PaperVPN-style fragment containing "<uuid>@papervpn.io#PaperVPN_AT"
	rawURI := "vless://" + uuid + "@203.0.113.10:443?security=reality&sni=example.com&pbk=PK#" + uuid + "@papervpn.io#PaperVPN_AT"
	node, err := ParseVLESSURI(rawURI, 1)
	if err != nil {
		t.Fatalf("ParseVLESSURI failed: %v", err)
	}
	if node.Name != "PaperVPN_AT" {
		t.Fatalf("expected PaperVPN_AT, got %q", node.Name)
	}

	// Case 2: Fragment is bare UUID -> must fall back without leaking UUID
	rawBare := "vless://" + uuid + "@203.0.113.10:443?security=tls#" + uuid
	nodeBare, err := ParseVLESSURI(rawBare, 2)
	if err != nil {
		t.Fatalf("ParseVLESSURI failed: %v", err)
	}
	if nodeBare.Name != "VLESS-2 (203.0.113.10)" {
		t.Fatalf("expected fallback name without UUID, got %q", nodeBare.Name)
	}

	// Case 3: Existing stored VLESSNode with legacy dirty Name -> SafeName() cleans it
	legacy := VLESSNode{
		ID:   "vless-1",
		Name: uuid + "@papervpn.io#PaperVPN_DE",
		UUID: uuid,
	}
	if got := legacy.SafeName(); got != "PaperVPN_DE" {
		t.Fatalf("SafeName() = %q, want PaperVPN_DE", got)
	}

	// Case 4: JSON tag with embedded UUID
	if got := SanitizeNodeName("Austria "+uuid+" Node", uuid, "fallback"); got != "Austria Node" {
		t.Fatalf("SanitizeNodeName embedded UUID = %q, want 'Austria Node'", got)
	}
}
