package ldapserver

import (
	"strconv"
	"strings"
)

// The filter types are the tags in RFC 4511 section 4.5.1.
const (
	filterAnd        = 0xa0
	filterOr         = 0xa1
	filterNot        = 0xa2
	filterEqual      = 0xa3
	filterSubstrings = 0xa4
	filterGreater    = 0xa5
	filterLess       = 0xa6
	filterPresent    = 0x87
	filterApprox     = 0xa8
	filterExtensible = 0xa9

	partInitial = 0x80
	partAny     = 0x81
	partFinal   = 0x82
)

// maxFilterDepth is how deep and, or and not may be nested.
const maxFilterDepth = 50

// Filter is a search filter, for example (&(objectClass=person)(uid=a*)).
type Filter struct {
	kind     byte
	children []Filter // and, or, not
	attr     string   // lower case
	value    string
	parts    []part // substrings
}

type part struct {
	kind byte
	text string // lower case
}

func parseFilter(p *parser, depth int) Filter {
	if depth > maxFilterDepth {
		p.fail()
		return Filter{}
	}
	tag, body := p.next()
	f := Filter{kind: tag}
	in := &parser{b: body}
	switch tag {
	case filterAnd, filterOr:
		for !in.empty() {
			f.children = append(f.children, parseFilter(in, depth+1))
		}
	case filterNot:
		f.children = []Filter{parseFilter(in, depth+1)}
	case filterEqual, filterApprox, filterGreater, filterLess:
		f.attr, f.value = strings.ToLower(in.str(tagOctetString)), in.str(tagOctetString)
	case filterPresent:
		f.attr, in.b = strings.ToLower(string(body)), nil
	case filterSubstrings:
		f.attr = strings.ToLower(in.str(tagOctetString))
		list := &parser{b: in.expect(tagSequence)}
		if list.empty() {
			in.fail()
		}
		for !list.empty() {
			kind, text := list.next()
			first, last := len(f.parts) == 0, list.empty()
			if kind != partAny && (kind != partInitial || !first) && (kind != partFinal || !last) {
				list.fail()
			}
			f.parts = append(f.parts, part{kind: kind, text: strings.ToLower(string(text))})
		}
		if list.err != nil {
			in.fail()
		}
	case filterExtensible:
		in.b = nil // matches nothing, see Match
	default:
		in.fail()
	}
	if in.err != nil || !in.empty() {
		p.fail()
	}
	return f
}

// Match says whether the attributes satisfy the filter. The attributes' names are
// lower case. Values are compared without regard to case, and as numbers in >= and
// <= when both are. An extensible match, (attr:rule:=value), matches nothing.
func (f Filter) Match(attrs map[string][]string) bool {
	switch f.kind {
	case filterAnd:
		for _, c := range f.children {
			if !c.Match(attrs) {
				return false
			}
		}
		return true
	case filterOr:
		for _, c := range f.children {
			if c.Match(attrs) {
				return true
			}
		}
		return false
	case filterNot:
		return !f.children[0].Match(attrs)
	case filterPresent:
		return len(attrs[f.attr]) > 0
	}
	for _, v := range attrs[f.attr] {
		if f.matchValue(v) {
			return true
		}
	}
	return false
}

func (f Filter) matchValue(v string) bool {
	switch f.kind {
	case filterEqual, filterApprox:
		return strings.EqualFold(v, f.value)
	case filterGreater:
		return compare(v, f.value) >= 0
	case filterLess:
		return compare(v, f.value) <= 0
	case filterSubstrings:
		v = strings.ToLower(v)
		for _, p := range f.parts {
			var ok bool
			switch p.kind {
			case partInitial:
				v, ok = strings.CutPrefix(v, p.text)
			case partAny:
				_, v, ok = strings.Cut(v, p.text)
			case partFinal:
				ok = strings.HasSuffix(v, p.text)
			}
			if !ok {
				return false
			}
		}
		return true
	}
	return false
}

func compare(a, b string) int {
	x, errX := strconv.ParseInt(a, 10, 64)
	y, errY := strconv.ParseInt(b, 10, 64)
	if errX == nil && errY == nil {
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
		return 0
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}
