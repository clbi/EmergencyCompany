package export

import (
	"regexp"
	"strings"

	"github.com/clbi/emergencycompany/internal/csvimport"
)

var (
	uidRE   = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)
	groupRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
)

// UID makes a user name from the source's account name (sAMAccountName or
// the start of the UPN). If that does not work, first.last as the GUI's
// CSV import suggests is used.
func UID(account, given, surname string) string {
	a := strings.ToLower(csvimport.Transliterate(strings.TrimSpace(account)))
	if i := strings.IndexByte(a, '@'); i >= 0 {
		a = a[:i]
	}
	a = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		case r == ' ':
			return '.'
		}
		return -1
	}, a)
	if uidRE.MatchString(a) {
		return a
	}
	if given != "" && surname != "" {
		return csvimport.SuggestUID(given, surname)
	}
	if a != "" && len(a) <= 31 {
		return "u" + a
	}
	return ""
}

// GroupName makes a group name the new directory accepts: "Ekonomi & Lön"
// becomes "ekonomi-lon".
func GroupName(name string) string {
	s := strings.ToLower(csvimport.Transliterate(strings.TrimSpace(name)))
	var b strings.Builder
	dash := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-.")
	if len(out) > 64 {
		out = strings.TrimRight(out[:64], "-.")
	}
	if out != "" && (out[0] < 'a' || out[0] > 'z') {
		out = "g" + out
		if len(out) > 64 {
			out = out[:64]
		}
	}
	if !groupRE.MatchString(out) {
		return ""
	}
	return out
}

// SplitName splits a display name into first name and last name when the source lacks
// them: "Anna Maria Svensson" gives "Anna Maria" and "Svensson".
func SplitName(display string) (given, surname string) {
	f := strings.Fields(display)
	if len(f) < 2 {
		return "", ""
	}
	return strings.Join(f[:len(f)-1], " "), f[len(f)-1]
}

// MailDomain gives the most common domain among the users' email addresses.
func MailDomain(users []User) string {
	count := map[string]int{}
	best, n := "", 0
	for _, u := range users {
		if u.System || u.Disabled {
			continue
		}
		i := strings.LastIndexByte(u.Mail, '@')
		if i < 0 {
			continue
		}
		d := strings.ToLower(u.Mail[i+1:])
		if strings.HasSuffix(d, ".onmicrosoft.com") {
			continue
		}
		count[d]++
		if count[d] > n || (count[d] == n && d < best) {
			best, n = d, count[d]
		}
	}
	return best
}
