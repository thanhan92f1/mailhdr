package mailhdr

import (
	"testing"
	"time"
)

func TestParseReceived(t *testing.T) {
	cases := []struct {
		in   string
		want Hop
	}{
		{
			"from mail.example.org (mail.example.org [192.0.2.7]) by mx.example.net (Postfix) with ESMTPS id ABC123 for <bob@example.net>; Sat, 26 Dec 2026 03:00:00 +0000",
			Hop{From: "mail.example.org", FromDetail: "mail.example.org [192.0.2.7]", IP: "192.0.2.7", By: "mx.example.net",
				With: "ESMTPS", ID: "ABC123", For: "bob@example.net", Time: time.Date(2026, 12, 26, 3, 0, 0, 0, time.UTC)},
		},
		{
			"from [192.0.2.9] (helo=client) by smtp.example.com with esmtpsa (TLS1.3) id 1kXyZ; Sat, 26 Dec 2026 10:00:00 +0700",
			Hop{From: "[192.0.2.9]", FromDetail: "helo=client", IP: "192.0.2.9", By: "smtp.example.com", With: "esmtpsa", ID: "1kXyZ", Time: time.Date(2026, 12, 26, 3, 0, 0, 0, time.UTC)},
		},
		{
			"by 2002:a05:6a00:1a0e:b0:6ea:bd59:d1e2 with SMTP id k14csp123; Sat, 26 Dec 2026 03:00:00 -0800 (PST)",
			Hop{By: "2002:a05:6a00:1a0e:b0:6ea:bd59:d1e2", With: "SMTP", ID: "k14csp123", Time: time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC)},
		},
		{
			"from client (unknown [IPv6:2001:db8::5]) (Authenticated sender: user) by mx.example.net (Postfix) with ESMTPSA",
			Hop{From: "client", FromDetail: "unknown [IPv6:2001:db8::5] Authenticated sender: user", IP: "2001:db8::5", By: "mx.example.net", With: "ESMTPSA"},
		},
		{
			"(qmail 1234 invoked by uid 89); 26 Dec 2026 03:00:00 -0000",
			Hop{Time: time.Date(2026, 12, 26, 3, 0, 0, 0, time.UTC)},
		},
		{
			"from a.example (a.example [::ffff:192.0.2.3]) by b.example; not a date",
			Hop{From: "a.example", FromDetail: "a.example [::ffff:192.0.2.3]", IP: "192.0.2.3", By: "b.example"},
		},
		{
			"from x (unbalanced comment by y; Sat, 26 Dec 2026 03:00:00 +0000",
			Hop{From: "x", FromDetail: "unbalanced comment by y; Sat, 26 Dec 2026 03:00:00 +0000"},
		},
	}
	for _, c := range cases {
		got := ParseReceived(c.in)
		got.Raw = ""
		if !got.Time.Equal(c.want.Time) {
			t.Errorf("%q: time %v, want %v", c.in, got.Time, c.want.Time)
		}
		got.Time, c.want.Time = time.Time{}, time.Time{}
		if got != c.want {
			t.Errorf("%q:\n got  %+v\n want %+v", c.in, got, c.want)
		}
	}
}

func TestFindIPBareWord(t *testing.T) {
	if got := findIP([]string{"unknown", "HELO x 198.51.100.4"}); got != "198.51.100.4" {
		t.Fatalf("got %q", got)
	}
	if got := findIP([]string{"no address here"}); got != "" {
		t.Fatalf("got %q", got)
	}
}
