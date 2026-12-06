package strategy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// YoutubeWSDisabled is the mode that adds nothing to a strategy.
const YoutubeWSDisabled = "disabled"

// YoutubeWS is service.bat's "YouTube WS" switch (Flowseal 2.0+): an extra
// profile for googlevideo.com that shrinks the TCP window in the handshake,
// so the server splits its first reply. The modes and their arguments live
// in service.bat, not in the strategies, so they are read from there.
type YoutubeWS struct {
	// Default is the mode a fresh Flowseal install runs.
	Default string
	// Modes are the choices in menu order.
	Modes []YoutubeWSMode
	// options and profile are the values service.bat gives
	// %YoutubeWSOptions% and %YoutubeWSProfile% for an enabled mode.
	options, profile string
}

// YoutubeWSMode is one menu entry.
type YoutubeWSMode struct {
	Name string
	// Actions are the --lua-desync calls applied to the TLS ClientHello.
	Actions string
	// Extra are global arguments the actions need, e.g. a --blob.
	Extra string
}

var (
	wsModeCall = regexp.MustCompile(`(?m)^call :youtube_ws_mode ([A-Za-z][A-Za-z0-9-]*)((?:[ \t]+"[^"\n]*")*)[ \t]*$`)
	wsQuoted   = regexp.MustCompile(`"([^"\n]*)"`)
	wsDefault  = regexp.MustCompile(`(?m)^if not exist "%YoutubeWSFile%" set "YoutubeWSRequestedMode=([A-Za-z][A-Za-z0-9-]*)"[ \t]*$`)
	wsOptions  = regexp.MustCompile(`(?m)^set "YoutubeWSOptions=(.+)"[ \t]*$`)
	wsProfile  = regexp.MustCompile(`(?m)^set "YoutubeWSProfile=(.+)"[ \t]*$`)
)

// ParseYoutubeWS reads the YouTube WS definitions from service.bat. It
// returns nil for a service.bat without the feature (Flowseal 1.x).
func ParseYoutubeWS(serviceBat []byte) (*YoutubeWS, error) {
	src := strings.ReplaceAll(string(serviceBat), "\r\n", "\n")
	if !strings.Contains(src, "YoutubeWS") {
		return nil, nil
	}
	y := &YoutubeWS{}
	for _, m := range wsModeCall.FindAllStringSubmatch(src, -1) {
		mode := YoutubeWSMode{Name: strings.ToLower(m[1])}
		quoted := wsQuoted.FindAllStringSubmatch(m[2], -1)
		if len(quoted) > 0 {
			mode.Actions = quoted[0][1]
		}
		if len(quoted) > 1 {
			mode.Extra = quoted[1][1]
		}
		y.Modes = append(y.Modes, mode)
	}
	if m := wsDefault.FindStringSubmatch(src); m != nil {
		y.Default = strings.ToLower(m[1])
	}
	if m := wsOptions.FindStringSubmatch(src); m != nil {
		y.options = m[1]
	}
	if m := wsProfile.FindStringSubmatch(src); m != nil {
		y.profile = m[1]
	}
	switch {
	case len(y.Modes) == 0, y.options == "", y.profile == "":
		return nil, errors.New("service.bat defines YouTube WS in a way this version cannot read")
	case !y.has(y.Default):
		return nil, fmt.Errorf("service.bat: default YouTube WS mode %q is not one of its modes", y.Default)
	}
	return y, nil
}

func (y *YoutubeWS) has(name string) bool {
	for _, m := range y.Modes {
		if m.Name == name {
			return true
		}
	}
	return false
}

// Names lists the mode names in menu order.
func (y *YoutubeWS) Names() []string {
	names := make([]string, len(y.Modes))
	for i, m := range y.Modes {
		names[i] = m.Name
	}
	return names
}

// Expand returns the values of %YoutubeWSOptions% and %YoutubeWSProfile%
// for a mode, following service.bat's youtube_ws_status.
func (y *YoutubeWS) Expand(mode string) (options, profile string, err error) {
	if mode == YoutubeWSDisabled {
		return "", "", nil
	}
	for _, m := range y.Modes {
		if m.Name != mode {
			continue
		}
		options = y.options
		if m.Extra != "" {
			options += " " + m.Extra
		}
		return options, strings.ReplaceAll(y.profile, "%YoutubeWSActions%", m.Actions), nil
	}
	return "", "", fmt.Errorf("unknown YouTube WS mode %q (this Flowseal release has: %s)", mode, strings.Join(y.Names(), ", "))
}
