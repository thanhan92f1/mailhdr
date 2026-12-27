// Package mailhdr parses the trace and authentication headers of an email
// message and points out problems: failed SPF, DKIM or DMARC, From
// addresses that do not match the authenticated domains, clock skew and
// slow hops in the Received chain, and missing mandatory headers.
//
// Only the header section is read; bodies and attachments are ignored.
package mailhdr

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
)

// MaxHeaderBytes bounds how much of a message Parse reads looking for the
// end of the header section.
const MaxHeaderBytes = 1 << 20

// Message holds the parsed headers of one email.
type Message struct {
	// Header is the raw header section with canonicalised keys.
	Header textproto.MIMEHeader `json:"-"`

	From       string    `json:"from,omitempty"`
	FromDomain string    `json:"from_domain,omitempty"`
	ReturnPath string    `json:"return_path,omitempty"`
	ReplyTo    string    `json:"reply_to,omitempty"`
	Subject    string    `json:"subject,omitempty"`
	MessageID  string    `json:"message_id,omitempty"`
	Date       time.Time `json:"date,omitzero"`

	// Hops lists the Received headers oldest first, i.e. in the order the
	// message travelled (the reverse of the order in the header section).
	Hops []Hop `json:"hops"`

	// Auth lists Authentication-Results headers in header order, topmost
	// (most recently added) first.
	Auth []AuthResults `json:"authentication_results,omitempty"`
}

// Parse reads the header section of a message (an .eml file, an mbox entry
// without the "From " line, or just the headers pasted from a mail client).
func Parse(r io.Reader) (*Message, error) {
	br := bufio.NewReader(io.LimitReader(r, MaxHeaderBytes))
	// Tolerate a leading mbox "From " line and blank lines.
	for {
		peek, err := br.Peek(5)
		if err != nil && len(peek) == 0 {
			return nil, errors.New("mailhdr: empty input")
		}
		if string(peek) == "From " {
			if _, err := br.ReadString('\n'); err != nil {
				return nil, errors.New("mailhdr: no headers after the mbox From line")
			}
			continue
		}
		if len(peek) > 0 && (peek[0] == '\n' || peek[0] == '\r') {
			_, _ = br.ReadByte()
			continue
		}
		break
	}
	hdr, err := textproto.NewReader(br).ReadMIMEHeader()
	if err != nil && (!errors.Is(err, io.EOF) || len(hdr) == 0) {
		return nil, fmt.Errorf("mailhdr: reading headers: %w", err)
	}
	if len(hdr) == 0 {
		return nil, errors.New("mailhdr: no headers found")
	}
	return FromHeader(hdr), nil
}

// FromHeader builds a Message from headers that were already parsed.
func FromHeader(h textproto.MIMEHeader) *Message {
	m := &Message{Header: h}
	m.Subject = decodeWords(h.Get("Subject"))
	m.MessageID = strings.TrimSpace(h.Get("Message-Id"))
	if d := h.Get("Date"); d != "" {
		m.Date = parseDate(d)
	}
	if from := h.Get("From"); from != "" {
		m.From = decodeWords(collapseSpace(from))
		if addr, err := mail.ParseAddress(from); err == nil {
			m.FromDomain = domainOf(addr.Address)
		} else if list, err := mail.ParseAddressList(from); err == nil && len(list) > 0 {
			m.FromDomain = domainOf(list[0].Address)
		}
	}
	if rp := h.Get("Return-Path"); rp != "" {
		m.ReturnPath = strings.Trim(strings.TrimSpace(rp), "<>")
	}
	if rt := h.Get("Reply-To"); rt != "" {
		m.ReplyTo = decodeWords(collapseSpace(rt))
	}

	received := h.Values("Received")
	m.Hops = make([]Hop, 0, len(received))
	for i := len(received) - 1; i >= 0; i-- {
		hop := ParseReceived(received[i])
		if n := len(m.Hops); n > 0 && !hop.Time.IsZero() && !m.Hops[n-1].Time.IsZero() {
			hop.Delay = hop.Time.Sub(m.Hops[n-1].Time)
			hop.DelaySeconds = int64(hop.Delay / time.Second)
		}
		m.Hops = append(m.Hops, hop)
	}
	for _, v := range h.Values("Authentication-Results") {
		m.Auth = append(m.Auth, ParseAuthResults(v))
	}
	return m
}

// TotalDelay is the time between the oldest and the newest timestamped hop.
func (m *Message) TotalDelay() time.Duration {
	var first, last time.Time
	for _, h := range m.Hops {
		if h.Time.IsZero() {
			continue
		}
		if first.IsZero() {
			first = h.Time
		}
		last = h.Time
	}
	if first.IsZero() {
		return 0
	}
	return last.Sub(first)
}

// TrustedAuth returns the Authentication-Results headers to rely on. When
// authservID is empty it returns only the topmost header, which was added
// by the last receiving server; headers further down could have been
// forged by the sender. Otherwise it returns every header whose
// authserv-id equals authservID (case-insensitive).
func (m *Message) TrustedAuth(authservID string) []AuthResults {
	if authservID == "" {
		if len(m.Auth) == 0 {
			return nil
		}
		return m.Auth[:1]
	}
	var out []AuthResults
	for _, a := range m.Auth {
		if strings.EqualFold(a.AuthServID, authservID) {
			out = append(out, a)
		}
	}
	return out
}

func domainOf(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(addr[at+1:], "."))
}

// decodeWords decodes RFC 2047 encoded words ("=?UTF-8?B?...?=") and
// returns the input unchanged when it cannot.
func decodeWords(s string) string {
	d := new(mime.WordDecoder)
	if out, err := d.DecodeHeader(s); err == nil {
		return out
	}
	return s
}
