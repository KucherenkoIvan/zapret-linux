package engine

import "testing"

func TestFromWinws(t *testing.T) {
	for path, want := range map[string]Engine{
		"winws.exe":                Zapret1,
		"%BIN%winws.exe":           Zapret1,
		"%BIN%winws2.exe":          Zapret2,
		`C:\zapret\bin\WinWS2.exe`: Zapret2,
		"bin/winws2.exe":           Zapret2,
	} {
		if got, ok := FromWinws(path); !ok || got != want {
			t.Errorf("FromWinws(%q) = %d, %t; want %d", path, got, ok, want)
		}
	}
	for _, path := range []string{"", "notwinws.exe", "winws.exe.bak", "winws3.exe", "winws2", `C:\winws2.exe\other.exe`} {
		if got, ok := FromWinws(path); ok {
			t.Errorf("FromWinws(%q) = %d, want no match", path, got)
		}
	}
}

func TestNames(t *testing.T) {
	if Zapret1.Binary() != "nfqws" || Zapret1.Repo() != "bol-van/zapret" || Zapret1.AssetName("v72.9") != "zapret-v72.9.tar.gz" || Zapret1.FwmarkOption() != "--dpi-desync-fwmark" {
		t.Error("zapret names changed")
	}
	if Zapret2.Binary() != "nfqws2" || Zapret2.Repo() != "bol-van/zapret2" || Zapret2.AssetName("v1.0.7") != "zapret2-v1.0.7.tar.gz" || Zapret2.FwmarkOption() != "--fwmark" {
		t.Error("zapret2 names changed")
	}
}
