package qr

import "testing"

func TestEncodePayloads(t *testing.T) {
	payloads := []struct {
		name string
		text string
	}{
		{
			"wg_conf",
			"# WARP-WG-2027-03-26-01\n[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 172.16.0.2/32, 2606:4700:110:8630::1/128\nDNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001\nMTU = 1280\n\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408",
		},
		{
			"wg_uri",
			"wg://engage.cloudflareclient.com:2408?publicKey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&privateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&ip=172.16.0.2,2606:4700:110:8630::1&dns=1.1.1.1,1.0.0.1&mtu=1280&reserved=187,151,104&udp=1&flag=CDN#WARP-WG-2027-03-26-01",
		},
		{
			"masque_uri",
			"masque://162.159.198.1:443?publicKey=MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r%2B%2Fh4mcG7SxI8tsW8OR1A5tv%2FzCzVbCRRh2t87%2FkxnP6lAy0lkr7qYwu%2Box%2Bk3dr6w%3D%3D&privateKey=MHcCAQEEIB019HIBTw2JhTC9jCNvLf856EF5fF03QO%2FgVdbDKhjooAoGCCqGSM49AwEHoUQDQgAE63rwoZgsfcCds7KO%2BE2zzzPA7TIC5IBuffiA4EIi0huYKiJHpEjwjvGo0XjaASE2WobD1%2B%2F4D5S5z96x2n0vMw%3D%3D&ip=172.16.0.2&dns=1.1.1.1,1.0.0.1&udp=1&flag=CDN#WARP-MASQUE-2027-03-26-01",
		},
		{
			"masque_mihomo_yaml",
			"proxies:\n  - name: WARP-MASQUE-2027-03-26-01\n    type: masque\n    server: 162.159.198.1\n    port: 443\n    private-key: MHcCAQEEIB019HIBTw2JhTC9jCNvLf856EF5fF03QO/gVdbDKhjooAoGCCqGSM49AwEHoUQDQgAE63rwoZgsfcCds7KO+E2zzzPA7TIC5IBuffiA4EIi0huYKiJHpEjwjvGo0XjaASE2WobD1+/4D5S5z96x2n0vMw==\n    public-key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==\n    ip: 172.16.0.2\n    ipv6: 2606:4700:110:8630:f5bf:42d7:e72d:62c5\n    mtu: 1280\n    udp: true\n    remote-dns-resolve: true\n    dns: [1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001]",
		},
		{
			"masque_usque_json",
			"{\n  \"name\": \"WARP-MASQUE-2027-03-26-01\",\n  \"expires\": \"2027-03-26\",\n  \"private_key\": \"MHcCAQEEIB019HIBTw2JhTC9jCNvLf856EF5fF03QO/gVdbDKhjooAoGCCqGSM49AwEHoUQDQgAE63rwoZgsfcCds7KO+E2zzzPA7TIC5IBuffiA4EIi0huYKiJHpEjwjvGo0XjaASE2WobD1+/4D5S5z96x2n0vMw==\",\n  \"endpoint_v4\": \"162.159.198.1\",\n  \"endpoint_v6\": \"2606:4700:103::1\",\n  \"endpoint_pub_key\": \"-----BEGIN PUBLIC KEY-----\\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG\\n7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==\\n-----END PUBLIC KEY-----\\n\",\n  \"license\": \"8192Kyvg-CA4506KR-6q0S32uO\",\n  \"id\": \"e55d670c-7e0f-4678-ab18-9e2323013f42\",\n  \"access_token\": \"2178b254-b19a-44ab-ac9a-eb20d48d2f00\",\n  \"ipv4\": \"172.16.0.2\",\n  \"ipv6\": \"2606:4700:110:8630:f5bf:42d7:e72d:62c5\"\n}",
		},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			mat, err := Encode(tc.text)
			if err != nil {
				t.Fatalf("Encode(%s) failed: %v", tc.name, err)
			}
			n := len(mat)
			if n < 29 {
				t.Fatalf("unexpectedly small matrix: %d", n)
			}
			for r, row := range mat {
				if len(row) != n {
					t.Fatalf("row %d length = %d, want %d", r, len(row), n)
				}
			}
			// Outer quiet zone border must be white (false).
			for i := 0; i < n; i++ {
				if mat[0][i] || mat[n-1][i] || mat[i][0] || mat[i][n-1] {
					t.Fatalf("quiet zone border violated at index %d", i)
				}
			}
		})
	}
}
