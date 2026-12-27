package mailhdr

import (
	"net/mail"
	"net/netip"
	"strings"
	"time"
)

// Hop is one parsed Received header.
type Hop struct {
	// Raw is the unfolded header value.
	Raw string `json:"raw"`

	// From is the host name the sending client announced (HELO/EHLO).
	From string `json:"from,omitempty"`

	// FromDetail is the comment after the from clause, usually the reverse
	// DNS name and the connecting IP as seen by the receiver.
	FromDetail string `json:"from_detail,omitempty"`

	// IP is the connecting address recorded by the receiver, if any.
	IP string `json:"ip,omitempty"`

	// By is the receiving host.
	By string `json:"by,omitempty"`

	// Via, With, ID and For are the remaining RFC 5321 clauses.
	Via  string `json:"via,omitempty"`
	With string `json:"with,omitempty"`
	ID   string `json:"id,omitempty"`
	For  string `json:"for,omitempty"`

	// Time is the timestamp after the semicolon; zero when missing or
	// unparsable.
	Time time.Time `json:"time,omitzero"`

	// Delay is the time since the previous (older) hop. It is zero for the
	// first hop and when either timestamp is missing; it is negative when
	// the clocks of two hops disagree.
	Delay time.Duration `json:"-"`

	// DelaySeconds is Delay in whole seconds, for JSON output.
	DelaySeconds int64 `json:"delay_seconds,omitempty"`
}

// ParseReceived parses the value of a Received header. It never fails:
// clauses it cannot recognise are ignored and missing fields stay empty.
func ParseReceived(value string) Hop {
	h := Hop{Raw: collapseSpace(value)}
	body := h.Raw
	if i := lastIndexOutsideComments(body, ';'); i >= 0 {
		h.Time = parseDate(body[i+1:])
		body = body[:i]
	}

	tokens := tokenize(body)
	for i := 0; i < len(tokens); i++ {
		key := strings.ToLower(tokens[i].text)
		if tokens[i].comment || i+1 >= len(tokens) || tokens[i+1].comment {
			continue
		}
		val := tokens[i+1].text
		var comments []string
		j := i + 2
		for ; j < len(tokens) && tokens[j].comment; j++ {
			comments = append(comments, tokens[j].text)
		}
		switch key {
		case "from":
			h.From = val
			h.FromDetail = strings.Join(comments, " ")
			h.IP = findIP(append([]string{val}, comments...))
		case "by":
			h.By = val
		case "via":
			h.Via = val
		case "with":
			h.With = val
		case "id":
			h.ID = val
		case "for":
			h.For = strings.Trim(val, "<>")
		default:
			continue
		}
		i = j - 1
	}
	return h
}

type token struct {
	text    string
	comment bool
}

// tokenize splits on whitespace, keeping parenthesised comments (which may
// nest and contain spaces) as single tokens.
func tokenize(s string) []token {
	var out []token
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '(':
			j := closingParen(s, i)
			if j < 0 {
				// Unbalanced: the rest of the header is the comment.
				return append(out, token{text: strings.TrimSpace(s[i+1:]), comment: true})
			}
			out = append(out, token{text: strings.TrimSpace(s[i+1 : j]), comment: true})
			i = j + 1
		default:
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '(' {
				j++
			}
			out = append(out, token{text: s[i:j]})
			i = j
		}
	}
	return out
}

// closingParen returns the index of the parenthesis that closes the one at
// s[open], honouring nesting and backslash escapes, or -1.
func closingParen(s string, open int) int {
	depth := 0
	for j := open; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

func lastIndexOutsideComments(s string, sep byte) int {
	depth, last := 0, -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				last = i
			}
		}
	}
	return last
}

// findIP returns the first IP literal found in the strings, looking inside
// square brackets first ("[192.0.2.1]", "[IPv6:2001:db8::1]") and then at
// bare words.
func findIP(parts []string) string {
	for _, p := range parts {
		for rest := p; ; {
			open := strings.IndexByte(rest, '[')
			if open < 0 {
				break
			}
			end := strings.IndexByte(rest[open:], ']')
			if end < 0 {
				break
			}
			lit := rest[open+1 : open+end]
			lit = strings.TrimPrefix(strings.TrimPrefix(lit, "IPv6:"), "ipv6:")
			if a, err := netip.ParseAddr(lit); err == nil {
				return a.Unmap().String()
			}
			rest = rest[open+end+1:]
		}
	}
	for _, p := range parts {
		for _, w := range strings.FieldsFunc(p, func(r rune) bool { return r == ' ' || r == ',' || r == '=' }) {
			w = strings.Trim(w, "[]()<>")
			if a, err := netip.ParseAddr(w); err == nil {
				return a.Unmap().String()
			}
		}
	}
	return ""
}

func parseDate(s string) time.Time {
	s = strings.TrimSpace(s)
	// Drop trailing comments such as "(PST)" or "(envelope-from ...)" that
	// some MTAs append and older parsers reject.
	for strings.HasSuffix(s, ")") {
		open := strings.LastIndexByte(s, '(')
		if open < 0 {
			break
		}
		s = strings.TrimSpace(s[:open])
	}
	if t, err := mail.ParseDate(s); err == nil {
		return t
	}
	for _, layout := range []string{
		"Mon, 2 Jan 2006 15:04:05 -0700 MST",
		"2 Jan 2006 15:04:05 -0700 MST",
		"Mon, 2 Jan 2006 15:04:05 MST",
		"Mon Jan 2 15:04:05 2006",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
