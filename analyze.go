package mailhdr

import (
	"fmt"
	"strings"
	"time"
)

// Severity orders findings.
type Severity int

// Severities, least to most serious.
const (
	Info Severity = iota
	Warning
	Error
)

func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warning:
		return "warning"
	case Error:
		return "error"
	}
	return fmt.Sprintf("Severity(%d)", int(s))
}

// MarshalText renders the severity as its name.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText parses "info", "warning" or "error".
func (s *Severity) UnmarshalText(b []byte) error {
	switch string(b) {
	case "info":
		*s = Info
	case "warning":
		*s = Warning
	case "error":
		*s = Error
	default:
		return fmt.Errorf("unknown severity %q", b)
	}
	return nil
}

// Finding is one observation about a message.
type Finding struct {
	Severity Severity `json:"severity"`
	Code     string   `json:"code"`
	Message  string   `json:"message"`
}

// Options tunes Analyze.
type Options struct {
	// AuthServID selects which Authentication-Results headers to trust; see
	// Message.TrustedAuth. Empty means the topmost header.
	AuthServID string

	// SlowHop is the per-hop delay reported as slow. Zero means 10 minutes.
	SlowHop time.Duration

	// ClockSkew is how far a hop may appear to go back in time before it is
	// reported. Zero means 2 minutes.
	ClockSkew time.Duration
}

// Analyze inspects the message and returns findings, most serious first.
func Analyze(m *Message, opt Options) []Finding {
	if opt.SlowHop == 0 {
		opt.SlowHop = 10 * time.Minute
	}
	if opt.ClockSkew == 0 {
		opt.ClockSkew = 2 * time.Minute
	}
	var out []Finding
	add := func(sev Severity, code, format string, args ...any) {
		out = append(out, Finding{Severity: sev, Code: code, Message: fmt.Sprintf(format, args...)})
	}

	// Mandatory and expected headers (RFC 5322 section 3.6).
	if m.Header.Get("From") == "" {
		add(Error, "no-from", "the message has no From header")
	} else if m.FromDomain == "" {
		add(Warning, "bad-from", "cannot extract an address from From: %q", m.From)
	}
	if len(m.Header.Values("From")) > 1 {
		add(Error, "multiple-from", "the message has %d From headers; DMARC receivers reject this", len(m.Header.Values("From")))
	}
	if m.Header.Get("Date") == "" {
		add(Warning, "no-date", "the message has no Date header")
	} else if m.Date.IsZero() {
		add(Warning, "bad-date", "cannot parse the Date header %q", m.Header.Get("Date"))
	}
	if m.MessageID == "" {
		add(Warning, "no-message-id", "the message has no Message-ID header; some receivers penalise this")
	}

	analyzeAuth(m, opt, add)
	analyzeIdentity(m, add)
	analyzeHops(m, opt, add)

	// Stable order: severity descending, then insertion order.
	sorted := make([]Finding, 0, len(out))
	for sev := Error; sev >= Info; sev-- {
		for _, f := range out {
			if f.Severity == sev {
				sorted = append(sorted, f)
			}
		}
	}
	return sorted
}

type addFunc func(sev Severity, code, format string, args ...any)

func analyzeAuth(m *Message, opt Options, add addFunc) {
	trusted := m.TrustedAuth(opt.AuthServID)
	if len(trusted) == 0 {
		if opt.AuthServID != "" && len(m.Auth) > 0 {
			add(Warning, "no-trusted-auth", "no Authentication-Results header from %s (found: %s)", opt.AuthServID, authServIDs(m.Auth))
		} else {
			add(Info, "no-auth-results", "no Authentication-Results header; SPF, DKIM and DMARC results are unknown")
		}
		return
	}

	var spf, dkim, dmarc []AuthResult
	for _, a := range trusted {
		spf = append(spf, a.Find("spf")...)
		dkim = append(dkim, a.Find("dkim")...)
		dmarc = append(dmarc, a.Find("dmarc")...)
	}

	switch {
	case len(dmarc) == 0:
		add(Info, "dmarc-missing", "the receiver recorded no DMARC result")
	case anyResult(dmarc, "pass"):
	case anyResult(dmarc, "fail"):
		add(Error, "dmarc-fail", "DMARC failed for %s%s", orUnknown(dmarc[0].Prop("header.from")), policySuffix(dmarc[0]))
	default:
		add(Warning, "dmarc-"+dmarc[0].Result, "DMARC result is %s for %s", dmarc[0].Result, orUnknown(dmarc[0].Prop("header.from")))
	}

	switch {
	case len(spf) == 0:
		add(Info, "spf-missing", "the receiver recorded no SPF result")
	case anyResult(spf, "pass"):
	case anyResult(spf, "fail"):
		add(Warning, "spf-fail", "SPF failed for %s", orUnknown(spfDomain(spf[0])))
	case anyResult(spf, "softfail"):
		add(Warning, "spf-softfail", "SPF soft-failed for %s", orUnknown(spfDomain(spf[0])))
	case anyResult(spf, "temperror", "permerror"):
		add(Warning, "spf-error", "SPF returned %s for %s; check the record for syntax errors or too many DNS lookups", spf[0].Result, orUnknown(spfDomain(spf[0])))
	default:
		add(Info, "spf-"+spf[0].Result, "SPF result is %s for %s", spf[0].Result, orUnknown(spfDomain(spf[0])))
	}

	passing := 0
	aligned := false
	for _, r := range dkim {
		if r.Result != "pass" {
			continue
		}
		passing++
		d := strings.ToLower(r.Prop("header.d"))
		if d == "" {
			d = domainOf(r.Prop("header.i"))
		}
		if m.FromDomain != "" && d != "" && relaxedAligned(d, m.FromDomain) {
			aligned = true
		}
	}
	switch {
	case len(dkim) == 0 || (len(dkim) == 1 && dkim[0].Result == "none"):
		add(Warning, "dkim-none", "the message is not DKIM-signed")
	case passing == 0:
		add(Warning, "dkim-fail", "no DKIM signature verified (%s)", resultList(dkim))
	case !aligned && m.FromDomain != "":
		add(Info, "dkim-unaligned", "DKIM passed, but no signing domain aligns with the From domain %s", m.FromDomain)
	}
}

func analyzeIdentity(m *Message, add addFunc) {
	if m.FromDomain == "" {
		return
	}
	if rp := domainOf(m.ReturnPath); rp != "" && !relaxedAligned(rp, m.FromDomain) {
		add(Info, "return-path-unaligned", "Return-Path domain %s differs from From domain %s (normal for mailing lists and ESPs; SPF cannot align)", rp, m.FromDomain)
	}
	if m.ReplyTo != "" {
		if d := replyToDomain(m.ReplyTo); d != "" && !relaxedAligned(d, m.FromDomain) {
			add(Warning, "reply-to-differs", "Reply-To domain %s differs from From domain %s; replies go elsewhere", d, m.FromDomain)
		}
	}
	if name, addr := splitDisplay(m.From); name != "" {
		if inner := emailIn(name); inner != "" && !strings.EqualFold(inner, addr) {
			add(Warning, "display-name-address", "From display name contains the address %s but the real address is %s", inner, addr)
		}
	}
}

func analyzeHops(m *Message, opt Options, add addFunc) {
	if len(m.Hops) == 0 {
		add(Info, "no-received", "no Received headers; this looks like a draft or the headers were stripped")
		return
	}
	for i, h := range m.Hops {
		label := hopLabel(i, h)
		if h.Time.IsZero() {
			add(Info, "hop-no-time", "%s has no parsable timestamp", label)
			continue
		}
		switch {
		case h.Delay < -opt.ClockSkew:
			add(Warning, "clock-skew", "%s is %s earlier than the previous hop; one of the clocks is wrong", label, roundDur(-h.Delay))
		case h.Delay > opt.SlowHop:
			add(Warning, "slow-hop", "%s took %s", label, roundDur(h.Delay))
		}
	}
	if first := firstTime(m.Hops); !m.Date.IsZero() && !first.IsZero() {
		if d := first.Sub(m.Date); d > 24*time.Hour {
			add(Info, "date-old", "the Date header is %s older than the first Received timestamp", roundDur(d))
		} else if d < -15*time.Minute {
			add(Warning, "date-future", "the Date header is %s later than the first Received timestamp; the sender's clock is wrong", roundDur(-d))
		}
	}
}

// relaxedAligned reports DMARC relaxed alignment using a simple
// organisational-domain approximation: the last two labels, or three when
// the second-level label is a common registry label such as "co" or "com"
// ("example.co.uk", "example.com.vn"). It does not consult the Public
// Suffix List.
func relaxedAligned(a, b string) bool {
	return strings.EqualFold(orgDomain(a), orgDomain(b))
}

func orgDomain(d string) string {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(d, ".")), ".")
	n := 2
	if len(labels) >= 3 && len(labels[len(labels)-1]) == 2 {
		switch labels[len(labels)-2] {
		case "co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "info", "biz", "name", "pro", "int", "health":
			n = 3
		}
	}
	if len(labels) <= n {
		return strings.Join(labels, ".")
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

func anyResult(rs []AuthResult, want ...string) bool {
	for _, r := range rs {
		for _, w := range want {
			if r.Result == w {
				return true
			}
		}
	}
	return false
}

func spfDomain(r AuthResult) string {
	if v := r.Prop("smtp.mailfrom"); v != "" {
		if d := domainOf(v); d != "" {
			return d
		}
		return v
	}
	return r.Prop("smtp.helo")
}

func policySuffix(r AuthResult) string {
	if p := r.Prop("policy.dmarc"); p != "" {
		return " (policy " + p + ")"
	}
	return ""
}

func resultList(rs []AuthResult) string {
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		s := r.Result
		if d := r.Prop("header.d"); d != "" {
			s = d + "=" + s
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

func authServIDs(as []AuthResults) string {
	ids := make([]string, 0, len(as))
	for _, a := range as {
		ids = append(ids, orUnknown(a.AuthServID))
	}
	return strings.Join(ids, ", ")
}

func orUnknown(s string) string {
	if s == "" {
		return "(unknown)"
	}
	return s
}

func replyToDomain(s string) string {
	_, addr := splitDisplay(s)
	return domainOf(addr)
}

// splitDisplay returns the display name and address of the first mailbox.
func splitDisplay(s string) (name, addr string) {
	if lt := strings.LastIndexByte(s, '<'); lt >= 0 {
		if gt := strings.IndexByte(s[lt:], '>'); gt > 0 {
			name = strings.Trim(strings.TrimSpace(s[:lt]), `"`)
			return name, strings.TrimSpace(s[lt+1 : lt+gt])
		}
	}
	if comma := strings.IndexByte(s, ','); comma >= 0 {
		s = s[:comma]
	}
	return "", strings.TrimSpace(s)
}

// emailIn returns the first thing in s that looks like an email address.
func emailIn(s string) string {
	for _, w := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '"' || r == '\'' || r == '(' || r == ')' || r == '<' || r == '>' || r == ','
	}) {
		at := strings.IndexByte(w, '@')
		if at > 0 && at < len(w)-1 && strings.Contains(w[at:], ".") {
			return w
		}
	}
	return ""
}

func hopLabel(i int, h Hop) string {
	switch {
	case h.By != "":
		return fmt.Sprintf("hop %d (by %s)", i+1, h.By)
	case h.From != "":
		return fmt.Sprintf("hop %d (from %s)", i+1, h.From)
	}
	return fmt.Sprintf("hop %d", i+1)
}

func firstTime(hops []Hop) time.Time {
	for _, h := range hops {
		if !h.Time.IsZero() {
			return h.Time
		}
	}
	return time.Time{}
}

func roundDur(d time.Duration) time.Duration {
	if d >= time.Hour {
		return d.Round(time.Minute)
	}
	return d.Round(time.Second)
}
