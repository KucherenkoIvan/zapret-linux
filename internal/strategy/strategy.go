// Package strategy reads Flowseal's general*.bat files and turns the winws
// or winws2 command line inside them into nfqws or nfqws2 arguments plus the
// port filters the Linux firewall must queue.
package strategy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/KucherenkoIvan/zapret-linux/internal/engine"
)

// Strategy is one Flowseal strategy: the winws arguments exactly as written
// in the .bat file, placeholders (%BIN%, %LISTS%, %GameFilter*%) intact.
type Strategy struct {
	// Name is the file name without the .bat suffix, e.g. "general (ALT2)".
	Name string
	// Slug is a shell-friendly alias, e.g. "alt2".
	Slug string
	// Engine is the zapret generation the .bat starts: winws.exe or
	// winws2.exe.
	Engine engine.Engine
	Args   []string
}

// Parse extracts the winws invocation from a .bat file.
func Parse(name string, src []byte) (*Strategy, error) {
	line, err := winwsLine(src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	tokens := tokenize(line)
	var eng engine.Engine
	i := slices.IndexFunc(tokens, func(t string) bool {
		e, ok := engine.FromWinws(t)
		if ok {
			eng = e
		}
		return ok
	})
	if i < 0 {
		return nil, fmt.Errorf("%s: winws is not a separate argument", name)
	}
	args := tokens[i+1:]
	if len(args) == 0 {
		return nil, fmt.Errorf("%s: winws has no arguments", name)
	}
	return &Strategy{Name: name, Slug: Slug(name), Engine: eng, Args: args}, nil
}

// winwsLine returns the logical line that runs winws, with cmd's caret line
// continuations joined.
func winwsLine(src []byte) (string, error) {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	start := slices.IndexFunc(lines, func(l string) bool {
		l = strings.ToLower(l)
		return slices.ContainsFunc(engine.All, func(e engine.Engine) bool { return strings.Contains(l, e.Winws()) })
	})
	if start < 0 {
		return "", errors.New("no winws invocation found")
	}
	var b strings.Builder
	for i, l := range lines[start:] {
		// Flowseal 2.0 separates profiles with empty lines inside the
		// continued command. cmd keeps reading past them, and so does
		// service.bat when it installs the service; they act as a space.
		if i > 0 && strings.TrimSpace(l) == "" {
			b.WriteByte(' ')
			continue
		}
		// Only a caret that is the very last character continues the line;
		// "^ " escapes a space, as in cmd.
		if cont, ok := strings.CutSuffix(l, "^"); ok && !strings.HasSuffix(cont, "^") {
			b.WriteString(cont)
			continue
		}
		b.WriteString(l)
		return b.String(), nil
	}
	return b.String(), nil
}

// tokenize splits a cmd.exe command line into arguments: whitespace
// separates, double quotes group and are dropped, and a caret outside
// quotes escapes the next character.
func tokenize(line string) []string {
	var (
		tokens  []string
		cur     strings.Builder
		inQuote bool
		pending bool // cur holds a token, possibly an empty "" one
	)
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == '"':
			inQuote = !inQuote
			pending = true
		case r == '^' && !inQuote && i+1 < len(runes):
			i++
			cur.WriteRune(runes[i])
			pending = true
		case unicode.IsSpace(r) && !inQuote:
			if pending {
				tokens = append(tokens, cur.String())
				cur.Reset()
				pending = false
			}
		default:
			cur.WriteRune(r)
			pending = true
		}
	}
	if pending {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// Slug derives a shell-friendly alias: "general (FAKE TLS AUTO ALT2)" becomes
// "fake-tls-auto-alt2" and "general" stays "general".
func Slug(name string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(name), "general"))
	var b strings.Builder
	dash := false
	for _, r := range rest {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			dash = false
			continue
		}
		dash = true
	}
	if b.Len() == 0 {
		return strings.ToLower(strings.TrimSpace(name))
	}
	return b.String()
}

// LoadDir parses every .bat file in dir except service*.bat, in the natural
// order service.bat shows them (ALT, ALT2, ..., ALT10). Files that are not
// strategies (e.g. a helper script Flowseal adds later) are skipped and
// reported in skipped, so one odd file cannot hide all the others.
func LoadDir(dir string) (strategies []*Strategy, skipped []error, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var out []*Strategy
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".bat")
		if !ok || e.IsDir() || strings.HasPrefix(strings.ToLower(name), "service") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, nil, err
		}
		s, err := Parse(name, src)
		if err != nil {
			skipped = append(skipped, err)
			continue
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *Strategy) int { return naturalCompare(a.Name, b.Name) })
	return out, skipped, nil
}

// Find looks a strategy up by exact name, file name, or slug.
func Find(all []*Strategy, query string) (*Strategy, error) {
	query = strings.TrimSuffix(strings.TrimSpace(query), ".bat")
	for _, s := range all {
		if s.Name == query {
			return s, nil
		}
	}
	for _, s := range all {
		if s.Slug == strings.ToLower(query) || strings.EqualFold(s.Name, query) {
			return s, nil
		}
	}
	return nil, fmt.Errorf("unknown strategy %q", query)
}

// naturalCompare orders strings with digit runs compared numerically, the way
// service.bat pads numbers before sorting.
func naturalCompare(a, b string) int {
	pad := func(s string) []byte {
		var out bytes.Buffer
		for i := 0; i < len(s); {
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j > i {
				out.WriteString(strings.Repeat("0", max(0, 8-(j-i))))
				out.WriteString(s[i:j])
				i = j
				continue
			}
			out.WriteByte(s[i])
			i++
		}
		return out.Bytes()
	}
	return bytes.Compare(bytes.ToLower(pad(a)), bytes.ToLower(pad(b)))
}
