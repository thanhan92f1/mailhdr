package mailhdr

import "strings"

// AuthResults is one parsed Authentication-Results header (RFC 8601).
type AuthResults struct {
	// AuthServID identifies the server that performed the checks.
	AuthServID string `json:"authserv_id"`

	// Results lists the method results in header order.
	Results []AuthResult `json:"results,omitempty"`
}

// AuthResult is a single method result such as "dkim=pass header.d=example.com".
type AuthResult struct {
	Method string `json:"method"`
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`

	// Props holds ptype.property=value pairs, e.g. "header.d", "smtp.mailfrom".
	Props map[string]string `json:"props,omitempty"`
}

// Prop returns a property value, or "".
func (r AuthResult) Prop(name string) string { return r.Props[name] }

// Find returns the results for a method ("spf", "dkim", "dmarc", "arc"...).
func (a AuthResults) Find(method string) []AuthResult {
	var out []AuthResult
	for _, r := range a.Results {
		if r.Method == method {
			out = append(out, r)
		}
	}
	return out
}

// ParseAuthResults parses the value of an Authentication-Results or
// ARC-Authentication-Results header. Unknown syntax is skipped rather than
// rejected; the "i=N;" instance tag of the ARC variant is ignored.
func ParseAuthResults(value string) AuthResults {
	parts := splitOutside(stripComments(collapseSpace(value)), ';')
	var a AuthResults
	for idx, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx == 0 || (a.AuthServID == "" && !strings.Contains(part, "=")) {
			if strings.HasPrefix(strings.ToLower(part), "i=") && a.AuthServID == "" {
				continue // ARC instance tag
			}
			fields := strings.Fields(part)
			if len(fields) > 0 && !strings.Contains(fields[0], "=") {
				a.AuthServID = strings.ToLower(fields[0])
				continue
			}
		}
		if strings.EqualFold(part, "none") {
			continue
		}
		if r, ok := parseResult(part); ok {
			a.Results = append(a.Results, r)
		}
	}
	return a
}

func parseResult(s string) (AuthResult, bool) {
	words := splitOutside(s, ' ')
	if len(words) == 0 {
		return AuthResult{}, false
	}
	method, result, ok := strings.Cut(words[0], "=")
	if !ok || method == "" || result == "" {
		return AuthResult{}, false
	}
	if i := strings.IndexByte(method, '/'); i >= 0 {
		method = method[:i]
	}
	r := AuthResult{Method: strings.ToLower(method), Result: strings.ToLower(result)}
	for _, w := range words[1:] {
		k, v, ok := strings.Cut(w, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(k)
		v = unquote(v)
		if k == "reason" {
			r.Reason = v
			continue
		}
		if r.Props == nil {
			r.Props = map[string]string{}
		}
		r.Props[k] = v
	}
	return r, true
}

// splitOutside splits s on sep, ignoring separators inside double quotes.
func splitOutside(s string, sep byte) []string {
	var out []string
	inQuote, start := false, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			inQuote = !inQuote
		case sep:
			if !inQuote {
				if f := strings.TrimSpace(s[start:i]); f != "" || sep == ';' {
					out = append(out, f)
				}
				start = i + 1
			}
		}
	}
	if start <= len(s) {
		if f := strings.TrimSpace(s[start:]); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func stripComments(s string) string {
	var b strings.Builder
	depth, inQuote := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			if depth == 0 {
				b.WriteByte(c)
				b.WriteByte(s[i+1])
			}
			i++
		case c == '"' && depth == 0:
			inQuote = !inQuote
			b.WriteByte(c)
		case c == '(' && !inQuote:
			depth++
		case c == ')' && !inQuote && depth > 0:
			depth--
			if depth == 0 {
				b.WriteByte(' ')
			}
		case depth == 0:
			b.WriteByte(c)
		}
	}
	return collapseSpace(b.String())
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
		s = strings.ReplaceAll(s, `\"`, `"`)
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return s
}
