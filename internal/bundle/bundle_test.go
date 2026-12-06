package bundle

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KucherenkoIvan/zapret-linux/internal/config"
	"github.com/KucherenkoIvan/zapret-linux/internal/strategy"
)

// installRelease copies a Flowseal fixture into a fake root.
func installRelease(t *testing.T, version string) config.Paths {
	t.Helper()
	p := config.Paths{Root: t.TempDir()}
	src := "../strategy/testdata/flowseal-" + version
	if err := os.CopyFS(p.Bundle(), os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Bundle(), VersionFile), []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func installFixture(t *testing.T) config.Paths { return installRelease(t, "1.10.3") }

var releases = []string{"1.10.3", "2.0.0"}

func resolve(t *testing.T, p config.Paths, c config.Config) *strategy.Resolved {
	t.Helper()
	env, err := Prepare(p, c)
	if err != nil {
		t.Fatal(err)
	}
	all, err := Strategies(p)
	if err != nil {
		t.Fatal(err)
	}
	s, err := strategy.Find(all, c.Strategy)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Resolve(env)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestEveryStrategyResolvesToExistingFiles(t *testing.T) {
	for _, version := range releases {
		p := installRelease(t, version)
		all, err := Strategies(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{config.IpsetLoaded, config.IpsetNone, config.IpsetAny} {
			for _, s := range all {
				c := config.Default()
				c.Ipset = mode
				c.Strategy = s.Slug
				res := resolve(t, p, c)
				if missing := MissingFiles(res.Files); len(missing) > 0 {
					t.Errorf("%s %s (ipset %s): missing %q", version, s.Name, mode, missing)
				}
			}
		}
	}
}

func TestIpsetModes(t *testing.T) {
	p := installFixture(t)
	// Flowseal ships switched to "none": the list itself is the .backup.
	for mode, want := range map[string]string{
		config.IpsetLoaded: filepath.Join(p.Bundle(), "lists", "ipset-all.txt.backup"),
		config.IpsetNone:   filepath.Join(p.Generated(), "ipset-none.txt"),
		config.IpsetAny:    filepath.Join(p.Generated(), "ipset-any.txt"),
	} {
		c := config.Default()
		c.Ipset = mode
		res := resolve(t, p, c)
		if !slices.Contains(res.Args, "--ipset="+want) {
			t.Errorf("%s: ipset not mapped to %s", mode, want)
		}
	}
	none, _ := os.ReadFile(filepath.Join(p.Generated(), "ipset-none.txt"))
	anyList, _ := os.ReadFile(filepath.Join(p.Generated(), "ipset-any.txt"))
	if string(none) != "203.0.113.113/32\n" || len(anyList) != 0 {
		t.Errorf("stand-ins: none=%q any=%q", none, anyList)
	}
}

// "loaded" must never quietly run on the placeholder: that is mode "none".
func TestIpsetLoadedFindsTheList(t *testing.T) {
	p := installFixture(t)
	lists := filepath.Join(p.Bundle(), "lists")
	c := config.Default()
	c.Ipset = config.IpsetLoaded

	// A user who switched to "loaded" on Windows has the list in place.
	if err := os.Rename(filepath.Join(lists, "ipset-all.txt.backup"), filepath.Join(lists, "ipset-all.txt")); err != nil {
		t.Fatal(err)
	}
	if res := resolve(t, p, c); !slices.Contains(res.Args, "--ipset="+filepath.Join(lists, "ipset-all.txt")) {
		t.Errorf("list in place not used: %q", res.Args)
	}

	// Placeholder and no backup: a bundle unpacked before the list was kept.
	if err := os.WriteFile(filepath.Join(lists, "ipset-all.txt"), []byte("203.0.113.113/32\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(p, c); err == nil || !strings.Contains(err.Error(), "zapret fetch") {
		t.Errorf("err = %v", err)
	}
	c.Ipset = config.IpsetNone
	if _, err := Prepare(p, c); err != nil {
		t.Errorf("other modes must not need the list: %v", err)
	}
}

func TestYoutubeWSSetting(t *testing.T) {
	p2 := installRelease(t, "2.0.0")
	c := config.Default()
	env, err := Prepare(p2, c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env.YoutubeWSProfile, "multidisorder:pos=1,midsld-1:ip_id=zero") || !strings.Contains(env.YoutubeWSOptions, "--wf-tcp-empty=1") {
		t.Errorf("default mode is not service.bat's ws-disorder: %q / %q", env.YoutubeWSOptions, env.YoutubeWSProfile)
	}
	c.YoutubeWS = "disabled"
	if env, err := Prepare(p2, c); err != nil || env.YoutubeWSOptions != "" || env.YoutubeWSProfile != "" {
		t.Errorf("disabled: %+v, %v", env, err)
	}
	c.YoutubeWS = "ws-nope"
	if _, err := Prepare(p2, c); err == nil {
		t.Error("unknown mode: want error")
	}

	// A release without the feature runs with the default, and says so when
	// a mode is asked for.
	p1 := installFixture(t)
	if env, err := Prepare(p1, config.Default()); err != nil || env.YoutubeWSProfile != "" {
		t.Errorf("flowseal 1.x default: %+v, %v", env, err)
	}
	c.YoutubeWS = "ws-fake"
	if _, err := Prepare(p1, c); err == nil || !strings.Contains(err.Error(), "no YouTube WS") {
		t.Errorf("flowseal 1.x with a mode: %v", err)
	}

	// service.bat changed beyond recognition: fail, unless switched off.
	if err := os.WriteFile(filepath.Join(p2.Bundle(), ServiceBat), []byte("set \"YoutubeWSProfile=--new\"\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(p2, config.Default()); err == nil || !strings.Contains(err.Error(), "youtube_ws disabled") {
		t.Errorf("unreadable service.bat: %v", err)
	}
	c.YoutubeWS = "disabled"
	if _, err := Prepare(p2, c); err != nil {
		t.Errorf("disabled must not read service.bat: %v", err)
	}
}

func TestUserListsCreatedOnceAndKept(t *testing.T) {
	p := installFixture(t)
	resolve(t, p, config.Default())
	path := filepath.Join(p.UserLists(), "list-general-user.txt")
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "domain.example.abc") {
		t.Fatalf("default user list = %q", b)
	}
	if err := os.WriteFile(path, []byte("example.org\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := resolve(t, p, config.Default())
	if b, _ := os.ReadFile(path); string(b) != "example.org\n" {
		t.Errorf("user edits overwritten: %q", b)
	}
	if !slices.Contains(res.Args, "--hostlist="+path) {
		t.Errorf("user list not referenced from %s", p.UserLists())
	}
}

func TestStrategiesNeedsFetch(t *testing.T) {
	if _, err := Strategies(config.Paths{Root: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "zapret fetch") {
		t.Errorf("err = %v", err)
	}
}
