package config

import "testing"

func TestTilesDefaults(t *testing.T) {
	c, err := Load(write(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tiles.CacheMB != 2048 || c.Tiles.Upstream != "" {
		t.Fatalf("defaults: %+v", c.Tiles)
	}
}

func TestTilesSection(t *testing.T) {
	c, err := Load(write(t, valid+"\n[tiles]\nupstream = \"https://tiles.openfreemap.org/planet\"\ncache_mb = 512\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tiles.CacheMB != 512 || c.Tiles.Upstream != "https://tiles.openfreemap.org/planet" {
		t.Fatalf("%+v", c.Tiles)
	}
	for _, bad := range []string{
		"upstream = \"http://x.example/planet\"",
		"upstream = \"http://127.0.0.1:8080/planet\"", // plain loopback only via the test hook
		"upstream = \"ftp://x\"",
		"upstream = \"https://\"",
		"cache_mb = 10",
		"cache_mb = 63",
		"cache_mb = 1048577",
		"cache_mb = -1",
		"color = \"red\"",
	} {
		if _, err := Load(write(t, valid+"\n[tiles]\n"+bad+"\n")); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, ok := range []string{"cache_mb = 64", "cache_mb = 1048576"} {
		if _, err := Load(write(t, valid+"\n[tiles]\n"+ok+"\n")); err != nil {
			t.Errorf("refused %q: %v", ok, err)
		}
	}
}

func TestTilesAllowPlainHook(t *testing.T) {
	allowPlain = true
	defer func() { allowPlain = false }()
	if _, err := Load(write(t, valid+"\n[tiles]\nupstream = \"http://127.0.0.1:8080/planet\"\n")); err != nil {
		t.Fatalf("hook: %v", err)
	}
	for _, bad := range []string{"http://x.example/planet", "http://127.0.0.1.example.org/planet"} {
		if _, err := Load(write(t, valid+"\n[tiles]\nupstream = \""+bad+"\"\n")); err == nil {
			t.Errorf("hook let %q through", bad)
		}
	}
}
