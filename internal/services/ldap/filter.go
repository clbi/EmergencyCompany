package ldap

import (
	"fmt"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// Filter är ett kompilerat LDAP-filter.
type Filter struct{ p *ber.Packet }

// CompileFilter tolkar ett filter som (&(objectClass=person)(uid=a*)).
func CompileFilter(s string) (Filter, error) {
	if strings.TrimSpace(s) == "" {
		s = "(objectClass=*)"
	}
	p, err := goldap.CompileFilter(s)
	if err != nil {
		return Filter{}, err
	}
	return Filter{p: p}, nil
}

// Match säger om attributen uppfyller filtret.
func (f Filter) Match(attrs map[string][]string) bool {
	return match(f.p, attrs)
}

func str(p *ber.Packet) string {
	if s, ok := p.Value.(string); ok {
		return s
	}
	return p.Data.String()
}

func values(attrs map[string][]string, name string) []string {
	return attrs[strings.ToLower(name)]
}

func match(p *ber.Packet, attrs map[string][]string) bool {
	switch p.Tag {
	case goldap.FilterAnd:
		for _, c := range p.Children {
			if !match(c, attrs) {
				return false
			}
		}
		return true
	case goldap.FilterOr:
		for _, c := range p.Children {
			if match(c, attrs) {
				return true
			}
		}
		return false
	case goldap.FilterNot:
		return len(p.Children) == 1 && !match(p.Children[0], attrs)
	case goldap.FilterPresent:
		return len(values(attrs, str(p))) > 0
	case goldap.FilterEqualityMatch, goldap.FilterApproxMatch:
		if len(p.Children) != 2 {
			return false
		}
		want := str(p.Children[1])
		for _, v := range values(attrs, str(p.Children[0])) {
			if strings.EqualFold(v, want) {
				return true
			}
		}
		return false
	case goldap.FilterGreaterOrEqual, goldap.FilterLessOrEqual:
		if len(p.Children) != 2 {
			return false
		}
		want := str(p.Children[1])
		for _, v := range values(attrs, str(p.Children[0])) {
			c := compare(v, want)
			if (p.Tag == goldap.FilterGreaterOrEqual && c >= 0) || (p.Tag == goldap.FilterLessOrEqual && c <= 0) {
				return true
			}
		}
		return false
	case goldap.FilterSubstrings:
		if len(p.Children) != 2 {
			return false
		}
		for _, v := range values(attrs, str(p.Children[0])) {
			if substrings(strings.ToLower(v), p.Children[1].Children) {
				return true
			}
		}
		return false
	}
	return false // extensibleMatch stöds inte
}

func substrings(v string, parts []*ber.Packet) bool {
	for _, part := range parts {
		s := strings.ToLower(str(part))
		switch part.Tag {
		case goldap.FilterSubstringsInitial:
			if !strings.HasPrefix(v, s) {
				return false
			}
			v = v[len(s):]
		case goldap.FilterSubstringsAny:
			i := strings.Index(v, s)
			if i < 0 {
				return false
			}
			v = v[i+len(s):]
		case goldap.FilterSubstringsFinal:
			if !strings.HasSuffix(v, s) {
				return false
			}
		}
	}
	return true
}

// compare jämför numeriskt om båda är tal, annars som text.
func compare(a, b string) int {
	var x, y int64
	if _, err := fmt.Sscan(a, &x); err == nil {
		if _, err := fmt.Sscan(b, &y); err == nil {
			switch {
			case x < y:
				return -1
			case x > y:
				return 1
			}
			return 0
		}
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}
