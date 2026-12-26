package warp

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLiveWarpRegistrationAndRotation(t *testing.T) {
	if os.Getenv("WARP_LIVE_TEST") != "1" {
		t.Skip("set WARP_LIVE_TEST=1 to run live Cloudflare API test")
	}

	client := NewClient()
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// Generate 3 WG + 1 MASQUE to test both protocols, automatic rotation at call #4,
	// and Retry-After cooldown recovery if Cloudflare 1015 triggers.
	var cfgs []*GeneratedConfig
	for i := 1; i <= 4; i++ {
		proto := ProtocolWireGuard
		if i == 4 {
			proto = ProtocolMasque
		}
		var waited bool
		cfg, err := client.GenerateWithOptions(ctx, proto, i, DefaultOptions(), func(sec int) {
			if !waited {
				waited = true
				t.Logf("call %d hit rate limit cooldown, waiting ~%ds...", i, sec)
			}
		})
		if err != nil {
			t.Fatalf("call %d (%s) failed: %v", i, proto.ShortName(), err)
		}
		cfgs = append(cfgs, cfg)
		t.Logf("call %d: %s expires=%s ip=%s fp=#%d(%d/3)", i, cfg.Name, cfg.Expires, cfg.IPv4, cfg.FingerprintID, cfg.FingerprintUse)
	}

	if cfgs[3].Protocol != ProtocolMasque {
		t.Fatal("expected MASQUE config on call 4")
	}
	if cfgs[3].FingerprintID <= cfgs[0].FingerprintID {
		t.Fatalf("expected fingerprint rotation by call 4: call1=FP#%d call4=FP#%d", cfgs[0].FingerprintID, cfgs[3].FingerprintID)
	}
	if cfgs[3].PeerPublicKeyRaw == "" || cfgs[3].PrivateKey == "" {
		t.Fatal("MASQUE keys empty")
	}
}
