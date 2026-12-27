package mailhdr

import "testing"

func TestParseAuthResults(t *testing.T) {
	a := ParseAuthResults(`mx.example.net 1; spf=pass (sender SPF authorized) smtp.mailfrom=bounce@example.com;
 dkim=pass (1024-bit key; unprotected) header.d=example.com header.i=@example.com header.s=sel1 header.b="AbC12";
 dkim=fail reason="signature verification failed" header.d=esp.example;
 dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com;
 arc=none`)
	if a.AuthServID != "mx.example.net" {
		t.Fatalf("authserv-id %q", a.AuthServID)
	}
	if len(a.Results) != 5 {
		t.Fatalf("got %d results: %+v", len(a.Results), a.Results)
	}
	if r := a.Find("spf")[0]; r.Result != "pass" || r.Prop("smtp.mailfrom") != "bounce@example.com" {
		t.Fatalf("spf %+v", r)
	}
	dkim := a.Find("dkim")
	if len(dkim) != 2 || dkim[0].Prop("header.b") != "AbC12" || dkim[1].Reason != "signature verification failed" {
		t.Fatalf("dkim %+v", dkim)
	}
	if a.Find("arc")[0].Result != "none" || len(a.Find("bimi")) != 0 {
		t.Fatal("arc/bimi")
	}
}

func TestParseAuthResultsVariants(t *testing.T) {
	if a := ParseAuthResults("mx.example.net; none"); a.AuthServID != "mx.example.net" || len(a.Results) != 0 {
		t.Fatalf("none: %+v", a)
	}
	a := ParseAuthResults("i=2; mx.example.net; dkim=pass header.d=example.com; SPF/1=Fail smtp.mailfrom=example.com")
	if a.AuthServID != "mx.example.net" || len(a.Results) != 2 || a.Results[1].Method != "spf" || a.Results[1].Result != "fail" {
		t.Fatalf("ARC variant: %+v", a)
	}
	a = ParseAuthResults("spf=pass smtp.mailfrom=example.com")
	if a.AuthServID != "" || len(a.Results) != 1 {
		t.Fatalf("missing authserv-id: %+v", a)
	}
	a = ParseAuthResults(`mx.example.net; dkim=fail reason="bad; really \"bad\"" header.d=example.com; garbage; =x`)
	if len(a.Results) != 1 || a.Results[0].Reason != `bad; really "bad"` {
		t.Fatalf("quoted reason: %+v", a)
	}
}
