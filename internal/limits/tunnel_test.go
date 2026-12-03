package limits

import "testing"

// D166: a request refused by its own bucket takes nothing from the overall one; one refused by the overall bucket
// gets its own token back.
func TestTunnelAllowBoth(t *testing.T) {
	per, all := NewKeyed(0, 2), NewKeyed(0, 3)
	for i := 0; i < 2; i++ {
		if !AllowBoth(per, "tunnel:aa/1.2.3.4", all, "tunnel:aa") {
			t.Fatalf("call %d refused", i)
		}
	}
	for i := 0; i < 5; i++ {
		if AllowBoth(per, "tunnel:aa/1.2.3.4", all, "tunnel:aa") {
			t.Fatal("past the phone's bucket")
		}
	}
	if !AllowBoth(per, "tunnel:aa/1.2.3.5", all, "tunnel:aa") { // the refusals above used no overall token
		t.Fatal("second phone refused")
	}
	if AllowBoth(per, "tunnel:aa/1.2.3.6", all, "tunnel:aa") {
		t.Fatal("past the overall bucket")
	}
	all.m["tunnel:aa"].tokens = 1 // the relay's budget comes back: the phone refused by it kept its own tokens
	if !AllowBoth(per, "tunnel:aa/1.2.3.6", all, "tunnel:aa") || !AllowBoth(per, "tunnel:aa/1.2.3.6", NewKeyed(0, 9), "tunnel:aa") {
		t.Fatal("phone refused by the overall bucket lost its own token")
	}
	if !AllowBoth(per, "9.9.9.9", all, "") || Overall("9.9.9.9") != "" {
		t.Fatal("a direct source has no overall bucket")
	}
	for in, want := range map[string]string{"tunnel:aa/1.2.3.4": "tunnel:aa", "tunnel:aa": "tunnel:aa",
		"tunnel:aa/2001:db8::/64": "tunnel:aa", "1.2.3.4": "", "": ""} {
		if got := Overall(in); got != want {
			t.Errorf("Overall(%q) = %q, want %q", in, got, want)
		}
	}
}

// D166: while the relay's bucket is empty, invented phone sources add no per-phone buckets.
func TestTunnelAllowBothNoKeyWhenCapped(t *testing.T) {
	per, all := NewKeyed(0, 2), NewKeyed(0, 1)
	if !AllowBoth(per, "tunnel:aa/1.2.3.4", all, "tunnel:aa") {
		t.Fatal("first call refused")
	}
	for i := 0; i < 100; i++ {
		if AllowBoth(per, "tunnel:aa/10.0.0."+string(rune('a'+i%26))+string(rune('a'+i/26)), all, "tunnel:aa") {
			t.Fatal("past the relay's bucket")
		}
	}
	if len(per.m) != 1 {
		t.Fatalf("%d per-phone buckets", len(per.m))
	}
}
