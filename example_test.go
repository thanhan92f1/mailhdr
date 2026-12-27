package mailhdr_test

import (
	"fmt"
	"strings"

	"github.com/thanhan92f1/mailhdr"
)

func Example() {
	raw := `Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=example.com;
 dkim=pass header.d=example.com; dmarc=fail header.from=example.org
Received: from out.example.com (out.example.com [192.0.2.25])
 by mx.example.net with ESMTPS id 1A2B; Sat, 26 Dec 2026 03:20:00 +0000
Received: from app.example.com by out.example.com with ESMTP id 9Z;
 Sat, 26 Dec 2026 03:00:00 +0000
From: Billing <billing@example.org>
Date: Sat, 26 Dec 2026 02:59:59 +0000
Message-ID: <1@example.org>

`
	m, err := mailhdr.Parse(strings.NewReader(raw))
	if err != nil {
		panic(err)
	}
	for _, h := range m.Hops {
		fmt.Printf("%s -> %s (+%s)\n", h.From, h.By, h.Delay)
	}
	for _, f := range mailhdr.Analyze(m, mailhdr.Options{}) {
		fmt.Printf("%s %s: %s\n", f.Severity, f.Code, f.Message)
	}
	// Output:
	// app.example.com -> out.example.com (+0s)
	// out.example.com -> mx.example.net (+20m0s)
	// error dmarc-fail: DMARC failed for example.org
	// warning slow-hop: hop 2 (by mx.example.net) took 20m0s
	// info dkim-unaligned: DKIM passed, but no signing domain aligns with the From domain example.org
}
