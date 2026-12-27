package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCleanMessage(t *testing.T) {
	code, out, _ := runCLI(t, "", "../../testdata/pass.eml")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{"Đơn hàng #1001 đã giao", "mx.example.net: spf=pass dkim=pass dmarc=pass", "192.0.2.25", "2001:db8::10", "Total delay: 5s", "No problems found."} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestSuspiciousMessageFails(t *testing.T) {
	code, out, _ := runCLI(t, "", "-q", "../../testdata/phish.eml")
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	if strings.Contains(out, "Hops") || !strings.HasPrefix(out, "error") || !strings.Contains(out, "dmarc-fail") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestStrictAndStdin(t *testing.T) {
	// Only warnings: passes normally, fails with -strict.
	msg := "From: a@example.com\nDate: Sat, 26 Dec 2026 03:04:00 +0000\n\n"
	if code, out, _ := runCLI(t, msg); code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, _, _ := runCLI(t, msg, "-strict", "-"); code != 1 {
		t.Fatalf("strict exit %d", code)
	}
}

func TestJSONMultipleFiles(t *testing.T) {
	code, out, _ := runCLI(t, "", "-json", "../../testdata/pass.eml", "../../testdata/phish.eml")
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	var reports []struct {
		File     string `json:"file"`
		Total    int64  `json:"total_delay_seconds"`
		Findings []struct {
			Severity string `json:"severity"`
			Code     string `json:"code"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &reports); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(reports) != 2 || reports[0].Total != 5 || len(reports[0].Findings) != 0 || reports[1].Findings[0].Code != "dmarc-fail" {
		t.Fatalf("%+v", reports)
	}
}

func TestControlCharactersAreNeutralised(t *testing.T) {
	msg := "From: a@example.com\nSubject: =?UTF-8?Q?hi=1B[2J=0Dfake?=\n\n"
	code, out, _ := runCLI(t, msg)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if strings.ContainsAny(out, "\x1b\r") || !strings.Contains(out, "hi?[2J?fake") {
		t.Fatalf("control characters leaked: %q", out)
	}
}

func TestErrors(t *testing.T) {
	if code, _, errOut := runCLI(t, "", "does-not-exist.eml"); code != 2 || !strings.Contains(errOut, "does-not-exist.eml") {
		t.Fatalf("missing file: %d %q", code, errOut)
	}
	if code, _, _ := runCLI(t, "", "-nope"); code != 2 {
		t.Fatalf("bad flag: %d", code)
	}
	if code, _, _ := runCLI(t, "", "-slow-hop", "0s"); code != 2 {
		t.Fatalf("zero slow-hop: %d", code)
	}
	if code, _, _ := runCLI(t, ""); code != 2 {
		t.Fatalf("empty stdin: %d", code)
	}
	if code, out, _ := runCLI(t, "", "-json", "does-not-exist.eml"); code != 2 || strings.TrimSpace(out) != "[]" {
		t.Fatalf("json with no readable file: %d %q", code, out)
	}
}

func TestVersionAndHelp(t *testing.T) {
	if code, out, _ := runCLI(t, "", "-version"); code != 0 || out != "mailhdr dev\n" {
		t.Fatalf("version: %d %q", code, out)
	}
	if code, _, errOut := runCLI(t, "", "-h"); code != 0 || !strings.Contains(errOut, "Usage: mailhdr") {
		t.Fatalf("help: %d %q", code, errOut)
	}
}
