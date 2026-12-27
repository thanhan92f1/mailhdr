// Command mailhdr explains the trace and authentication headers of email
// messages: the Received path with per-hop delays, SPF/DKIM/DMARC results,
// and anything that looks wrong.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thanhan92f1/mailhdr"
)

var version = "dev"

const usage = `Usage: mailhdr [flags] [FILE...]

Reads email messages (.eml files, or headers copied from "show original")
and prints the Received path, the authentication results and findings.
With no FILE, or when FILE is -, reads standard input.

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type report struct {
	File     string            `json:"file"`
	Message  *mailhdr.Message  `json:"message"`
	Total    int64             `json:"total_delay_seconds"`
	Findings []mailhdr.Finding `json:"findings"`
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mailhdr", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	asJSON := fs.Bool("json", false, "print JSON instead of text")
	authserv := fs.String("authserv-id", "", "trust Authentication-Results from this server only (default: the topmost header)")
	slow := fs.Duration("slow-hop", 10*time.Minute, "report hops slower than this")
	skew := fs.Duration("skew", 2*time.Minute, "report hops that go back in time by more than this")
	strict := fs.Bool("strict", false, "exit 1 on warnings as well as errors")
	quiet := fs.Bool("q", false, "print only findings")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "mailhdr %s\n", version)
		return 0
	}
	if *slow <= 0 || *skew <= 0 {
		fmt.Fprintln(stderr, "mailhdr: -slow-hop and -skew must be positive")
		return 2
	}

	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	opt := mailhdr.Options{AuthServID: *authserv, SlowHop: *slow, ClockSkew: *skew}
	threshold := mailhdr.Error
	if *strict {
		threshold = mailhdr.Warning
	}

	exit := 0
	var reports []report
	for _, name := range files {
		m, err := parseFile(name, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "mailhdr: %s: %v\n", name, err)
			exit = 2
			continue
		}
		r := report{File: name, Message: m, Total: int64(m.TotalDelay() / time.Second), Findings: mailhdr.Analyze(m, opt)}
		if r.Findings == nil {
			r.Findings = []mailhdr.Finding{}
		}
		for _, f := range r.Findings {
			if f.Severity >= threshold && exit == 0 {
				exit = 1
			}
		}
		reports = append(reports, r)
	}

	if *asJSON {
		if reports == nil {
			reports = []report{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(reports); err != nil {
			fmt.Fprintf(stderr, "mailhdr: %v\n", err)
			return 2
		}
		return exit
	}
	for i, r := range reports {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		printText(stdout, r, len(files) > 1, *quiet, *authserv)
	}
	return exit
}

func parseFile(name string, stdin io.Reader) (*mailhdr.Message, error) {
	if name == "-" {
		return mailhdr.Parse(stdin)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return mailhdr.Parse(f)
}

func printText(w io.Writer, r report, withName, quiet bool, authserv string) {
	m := r.Message
	if withName {
		fmt.Fprintf(w, "== %s\n", r.File)
	}
	if !quiet {
		fmt.Fprintf(w, "From:     %s\n", orDash(clean(m.From)))
		if m.ReturnPath != "" {
			fmt.Fprintf(w, "Return:   %s\n", clean(m.ReturnPath))
		}
		fmt.Fprintf(w, "Subject:  %s\n", orDash(clean(m.Subject)))
		if !m.Date.IsZero() {
			fmt.Fprintf(w, "Date:     %s\n", m.Date.Format("2006-01-02 15:04:05 -0700"))
		}
		for _, a := range m.TrustedAuth(authserv) {
			fmt.Fprintf(w, "Auth:     %s: %s\n", orDash(clean(a.AuthServID)), clean(summarize(a)))
		}

		if len(m.Hops) > 0 {
			fmt.Fprintln(w, "\nHops (oldest first):")
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "  #\tFROM\tIP\tBY\tWITH\tTIME (UTC)\tDELAY")
			for i, h := range m.Hops {
				t, d := "-", ""
				if !h.Time.IsZero() {
					t = h.Time.UTC().Format("2006-01-02 15:04:05")
					if i > 0 && h.Delay != 0 {
						d = h.Delay.String()
					}
				}
				fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%s\t%s\t%s\n", i+1, orDash(clean(h.From)), orDash(h.IP), orDash(clean(h.By)), orDash(clean(h.With)), t, d)
			}
			_ = tw.Flush()
			fmt.Fprintf(w, "Total delay: %s\n", m.TotalDelay())
		}
		fmt.Fprintln(w)
	}

	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "No problems found.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, f := range r.Findings {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", f.Severity, f.Code, clean(f.Message))
	}
	_ = tw.Flush()
}

func summarize(a mailhdr.AuthResults) string {
	parts := make([]string, 0, len(a.Results))
	for _, r := range a.Results {
		parts = append(parts, r.Method+"="+r.Result)
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}

// clean replaces control characters, so that a crafted header cannot send
// terminal escape sequences or fake extra lines to the user's terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
