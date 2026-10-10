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

// installFixture copies the Flowseal fixture into a fake root.
func installFixture(t *testing.T) config.Paths {
	t.Helper()
	p := config.Paths{Root: t.TempDir()}
	src := "../strategy/testdata/flowseal-1.10.3"
	if err := os.CopyFS(p.Bundle(), os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.Bundle(), VersionFile), []byte("1.10.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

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
	p := installFixture(t)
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
				t.Errorf("%s (ipset %s): missing %q", s.Name, mode, missing)
			}
		}
	}
}

func TestIpsetModes(t *testing.T) {
	p := installFixture(t)
	for mode, want := range map[string]string{
		config.IpsetLoaded: filepath.Join(p.Bundle(), "lists", "ipset-all.txt"),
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
