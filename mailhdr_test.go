package mailhdr

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, name string) *Message {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := Parse(f)
	if err != nil {
		t.Fatalf("Parse(%s): %v", name, err)
	}
	return m
}

func codes(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

func has(fs []Finding, code string) bool {
	for _, f := range fs {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestParseCleanMessage(t *testing.T) {
	m := load(t, "pass.eml")
	if m.FromDomain != "example.com" || m.Subject != "Đơn hàng #1001 đã giao" {
		t.Fatalf("from domain %q subject %q", m.FromDomain, m.Subject)
	}
	if m.ReturnPath != "bounce+abc@mail.example.com" || m.MessageID != "<20261226015958.1001@example.com>" {
		t.Fatalf("return-path %q message-id %q", m.ReturnPath, m.MessageID)
	}
	if len(m.Hops) != 3 {
		t.Fatalf("got %d hops", len(m.Hops))
	}
	first, second, third := m.Hops[0], m.Hops[1], m.Hops[2]
	if first.By != "out.mail.example.com" || first.IP != "2001:db8::10" || first.With != "ESMTPSA" || first.ID != "xyz123" {
		t.Fatalf("first hop: %+v", first)
	}
	if second.From != "out.mail.example.com" || second.IP != "192.0.2.25" || second.For != "alice@example.net" {
		t.Fatalf("second hop: %+v", second)
	}
	if second.Delay != 3*time.Second || third.Delay != 2*time.Second || first.Delay != 0 {
		t.Fatalf("delays %v %v %v", first.Delay, second.Delay, third.Delay)
	}
	if want := time.Date(2026, 12, 26, 2, 0, 2, 0, time.UTC); !first.Time.Equal(want) {
		t.Fatalf("first hop time %v, want %v", first.Time, want)
	}
	if m.TotalDelay() != 5*time.Second {
		t.Fatalf("total delay %v", m.TotalDelay())
	}
	if fs := Analyze(m, Options{}); len(fs) != 0 {
		t.Fatalf("expected no findings, got %v", fs)
	}
}

func TestAnalyzeSuspiciousMessage(t *testing.T) {
	m := load(t, "phish.eml")
	fs := Analyze(m, Options{})
	for _, want := range []string{"dmarc-fail", "spf-softfail", "dkim-none", "reply-to-differs", "display-name-address", "clock-skew", "slow-hop", "no-message-id"} {
		if !has(fs, want) {
			t.Errorf("missing %s in %v", want, codes(fs))
		}
	}
	if fs[0].Code != "dmarc-fail" || fs[0].Severity != Error {
		t.Fatalf("first finding should be the DMARC error, got %+v", fs[0])
	}
	if !strings.Contains(fs[0].Message, "policy quarantine") {
		t.Fatalf("policy missing from %q", fs[0].Message)
	}
	for i := 1; i < len(fs); i++ {
		if fs[i].Severity > fs[i-1].Severity {
			t.Fatalf("findings not sorted: %v", fs)
		}
	}
	if m.Hops[1].IP != "198.51.100.7" || m.Hops[1].From != "unknown" {
		t.Fatalf("hop 2: %+v", m.Hops[1])
	}
}

func TestForgedLowerAuthResultsAreIgnored(t *testing.T) {
	m := load(t, "phish.eml")
	if len(m.Auth) != 2 {
		t.Fatalf("expected 2 Authentication-Results, got %d", len(m.Auth))
	}
	// By default only the topmost header is trusted, so the forged "pass"
	// further down must not hide the failure.
	if trusted := m.TrustedAuth(""); len(trusted) != 1 || trusted[0].Find("dmarc")[0].Result != "fail" {
		t.Fatalf("trusted = %+v", trusted)
	}
	// Naming the authserv-id trusts every header with that id.
	if got := m.TrustedAuth("MX.example.net"); len(got) != 2 {
		t.Fatalf("by id: %d headers", len(got))
	}
	fs := Analyze(m, Options{AuthServID: "mx.example.org"})
	if !has(fs, "no-trusted-auth") || has(fs, "dmarc-fail") {
		t.Fatalf("unexpected findings for an unknown authserv-id: %v", codes(fs))
	}
}

func TestMinimalMessage(t *testing.T) {
	m := load(t, "minimal.eml")
	fs := Analyze(m, Options{})
	for _, want := range []string{"bad-from", "no-date", "no-message-id", "no-auth-results", "no-received"} {
		if !has(fs, want) {
			t.Errorf("missing %s in %v", want, codes(fs))
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{"", "\n\n", "From someone\n"} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("Parse(%q) should fail", in)
		}
	}
}

func TestHeadersOnlyWithoutBody(t *testing.T) {
	m, err := Parse(strings.NewReader("From: a@example.com\nDate: Sat, 26 Dec 2026 03:04:00 +0000\nMessage-ID: <x@example.com>"))
	if err != nil {
		t.Fatal(err)
	}
	if m.FromDomain != "example.com" || m.Date.IsZero() {
		t.Fatalf("%+v", m)
	}
}

func TestDateChecks(t *testing.T) {
	base := "From: a@example.com\nMessage-ID: <x@example.com>\n" +
		"Received: from a.example.com ([192.0.2.1]) by b.example.com; Sat, 26 Dec 2026 03:00:00 +0000\n"
	cases := []struct{ date, code string }{
		{"Date: Sat, 26 Dec 2026 04:00:00 +0000\n", "date-future"},
		{"Date: Wed, 23 Dec 2026 03:00:00 +0000\n", "date-old"},
		{"Date: yesterday\n", "bad-date"},
	}
	for _, c := range cases {
		m, err := Parse(strings.NewReader(base + c.date + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if fs := Analyze(m, Options{}); !has(fs, c.code) {
			t.Errorf("%q: missing %s in %v", c.date, c.code, codes(fs))
		}
	}
}

func TestMultipleFrom(t *testing.T) {
	m, err := Parse(strings.NewReader("From: a@example.com\nFrom: b@example.org\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !has(Analyze(m, Options{}), "multiple-from") {
		t.Fatal("expected multiple-from")
	}
}

func TestDKIMAlignment(t *testing.T) {
	hdr := "From: a@shop.example.com\nAuthentication-Results: mx.example.net; spf=pass smtp.mailfrom=esp.example; dkim=pass header.d=esp.example; dmarc=pass header.from=shop.example.com\n\n"
	m, err := Parse(strings.NewReader(hdr))
	if err != nil {
		t.Fatal(err)
	}
	fs := Analyze(m, Options{})
	if !has(fs, "dkim-unaligned") {
		t.Fatalf("expected dkim-unaligned in %v", codes(fs))
	}
	hdr = strings.Replace(hdr, "header.d=esp.example", "header.d=example.com", 1)
	m, _ = Parse(strings.NewReader(hdr))
	if has(Analyze(m, Options{}), "dkim-unaligned") {
		t.Fatal("example.com should align with shop.example.com")
	}
	hdr = strings.Replace(hdr, "dkim=pass header.d=example.com", "dkim=fail header.d=example.com", 1)
	m, _ = Parse(strings.NewReader(hdr))
	if fs := Analyze(m, Options{}); !has(fs, "dkim-fail") {
		t.Fatalf("expected dkim-fail in %v", codes(fs))
	}
}

func TestOrgDomain(t *testing.T) {
	cases := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"mail.example.com", "example.com"},
		{"a.b.example.co.uk", "example.co.uk"},
		{"shop.example.com.vn", "example.com.vn"},
		{"example.vn", "example.vn"},
		{"mail.example.vn", "example.vn"},
		{"com", "com"},
		{"Mail.Example.COM.", "example.com"},
	}
	for _, c := range cases {
		if got := orgDomain(c.in); got != c.want {
			t.Errorf("orgDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestJSON(t *testing.T) {
	m := load(t, "pass.eml")
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"delay_seconds":3`, `"authserv_id":"mx.example.net"`, `"by":"mx.example.net"`, `"ip":"2001:db8::10"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON lacks %s: %s", want, b)
		}
	}

	fb, _ := json.Marshal(Finding{Severity: Warning, Code: "x"})
	var f Finding
	if err := json.Unmarshal(fb, &f); err != nil || f.Severity != Warning {
		t.Fatalf("finding round trip: %s %v", fb, err)
	}
	if err := f.Severity.UnmarshalText([]byte("bad")); err == nil {
		t.Fatal("expected error")
	}
	if Severity(7).String() != "Severity(7)" {
		t.Fatal("unexpected String")
	}
}
