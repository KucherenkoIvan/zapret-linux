package portlist

import "testing"

func TestParse(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"443", "443"},
		{"80,443", "80,443"},
		{"443,80", "80,443"},
		{" 80 , 443 ", "80,443"},
		{"50000-50100", "50000-50100"},
		{"80,443,2053,8443,1024-65535", "80,443,1024-65535"},
		{"1-10,11-20", "1-20"},
		{"1-10,5-7", "1-10"},
		{"443,443", "443"},
		{"65535", "65535"},
	}
	for _, tt := range tests {
		got, err := Parse(tt.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.in, err)
			continue
		}
		if got.String() != tt.want {
			t.Errorf("Parse(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, in := range []string{"", "0", "65536", "80,", "a", "10-5", "1-", "-5", "%GameFilterTCP%"} {
		if l, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %q, want error", in, l)
		}
	}
}

func TestUnion(t *testing.T) {
	a, _ := Parse("80,443")
	b, _ := Parse("444-500,79")
	if got := a.Union(b).String(); got != "79-80,443-500" {
		t.Errorf("Union = %q", got)
	}
	if got := List(nil).Union(nil); !got.Empty() {
		t.Errorf("empty union = %q", got)
	}
}
