// Package csvimport reads users from a CSV file, which the technician may have
// got from the company's payroll system or a spreadsheet.
//
// Columns (the header row decides the order; case and åäö do not matter):
// first name, last name, and optionally username, email, phone, role and groups,
// in English or Swedish. The separator can be semicolon (Swedish Excel), comma or tab.
// Groups are separated by comma, vertical bar or space.
package csvimport

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Row is a row from the file.
type Row struct {
	Line        int      `json:"line"`
	UID         string   `json:"uid"`
	GivenName   string   `json:"givenName"`
	Surname     string   `json:"surname"`
	Mail        string   `json:"mail"`
	Phone       string   `json:"phone,omitempty"`
	Title       string   `json:"title,omitempty"`
	Groups      []string `json:"groups"`
	Errors      []string `json:"errors,omitempty"`
	GeneratedID bool     `json:"generatedUid,omitempty"`
}

// OK says whether the row can be imported.
func (r Row) OK() bool { return len(r.Errors) == 0 }

var columns = map[string][]string{
	"givenName": {"förnamn", "fornamn", "givenname", "firstname", "first name", "tilltalsnamn"},
	"surname":   {"efternamn", "surname", "lastname", "last name", "sn"},
	"uid":       {"användarnamn", "anvandarnamn", "uid", "username", "användare", "login"},
	"mail":      {"e-post", "epost", "email", "e-mail", "mail", "e-postadress"},
	"phone":     {"telefon", "telefonnummer", "mobil", "mobilnummer", "mobiltelefon", "phone", "phone number", "telephone", "mobile"},
	"title":     {"titel", "roll", "befattning", "title", "job title", "role"},
	"groups":    {"grupper", "grupp", "groups", "group", "avdelning"},
}

var (
	uidRE   = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)
	groupRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
)

// Parse reads the file. domain is used to suggest email addresses.
func Parse(r io.Reader, domain string) ([]Row, error) {
	data, err := io.ReadAll(io.LimitReader(r, 10<<20))
	if err != nil {
		return nil, err
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // UTF-8 BOM from Excel
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("the file is empty")
	}
	cr := csv.NewReader(bytes.NewReader(data))
	cr.Comma = detectSeparator(data)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	header, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("read the header row: %w", err)
	}
	idx := map[string]int{}
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(h))
		for key, names := range columns {
			for _, n := range names {
				if h == n {
					idx[key] = i
				}
			}
		}
	}
	if _, ok := idx["givenName"]; !ok {
		return nil, errors.New("the column first name is missing in the header row")
	}
	if _, ok := idx["surname"]; !ok {
		return nil, errors.New("the column last name is missing in the header row")
	}

	var rows []Row
	seen := map[string]int{}
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		line, _ := cr.FieldPos(0)
		if err != nil {
			rows = append(rows, Row{Line: line, Errors: []string{"the line could not be read: " + err.Error()}})
			continue
		}
		get := func(key string) string {
			i, ok := idx[key]
			if !ok || i >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[i])
		}
		if strings.Join(rec, "") == "" {
			continue // tom rad
		}
		row := Row{Line: line, GivenName: get("givenName"), Surname: get("surname"), UID: strings.ToLower(get("uid")), Mail: get("mail"),
			Phone: get("phone"), Title: get("title")}
		if row.GivenName == "" {
			row.Errors = append(row.Errors, "first name is missing")
		}
		if row.Surname == "" {
			row.Errors = append(row.Errors, "last name is missing")
		}
		if row.UID == "" && row.GivenName != "" && row.Surname != "" {
			row.UID = SuggestUID(row.GivenName, row.Surname)
			row.GeneratedID = true
		}
		if row.UID != "" && !uidRE.MatchString(row.UID) {
			row.Errors = append(row.Errors, fmt.Sprintf("invalid username %q", row.UID))
		}
		if row.Mail == "" && row.UID != "" && domain != "" {
			row.Mail = row.UID + "@" + domain
		}
		if row.Mail != "" && (!strings.Contains(row.Mail, "@") || strings.ContainsAny(row.Mail, " ,;")) {
			row.Errors = append(row.Errors, fmt.Sprintf("invalid email address %q", row.Mail))
		}
		for _, g := range strings.FieldsFunc(get("groups"), func(r rune) bool { return r == ',' || r == '|' || unicode.IsSpace(r) }) {
			g = strings.ToLower(Transliterate(g))
			if !groupRE.MatchString(g) {
				row.Errors = append(row.Errors, fmt.Sprintf("invalid group name %q", g))
				continue
			}
			row.Groups = append(row.Groups, g)
		}
		if prev, dup := seen[row.UID]; dup && row.UID != "" {
			if row.GeneratedID {
				// Make suggested names unique: anna.svensson2.
				for n := 2; ; n++ {
					cand := fmt.Sprintf("%s%d", row.UID, n)
					if _, taken := seen[cand]; !taken {
						row.UID = cand
						if strings.HasPrefix(row.Mail, strings.TrimRight(cand, "0123456789")+"@") {
							row.Mail = cand + "@" + domain
						}
						break
					}
				}
			} else {
				row.Errors = append(row.Errors, fmt.Sprintf("the username %q already exists on line %d", row.UID, prev))
			}
		}
		if row.UID != "" {
			seen[row.UID] = line
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, errors.New("the file contains no users")
	}
	return rows, nil
}

func detectSeparator(data []byte) rune {
	first, _ := bufio.NewReader(bytes.NewReader(data)).ReadString('\n')
	best, n := ',', 0
	for _, c := range []rune{';', ',', '\t'} {
		if k := strings.Count(first, string(c)); k > n {
			best, n = c, k
		}
	}
	return best
}

// SuggestUID suggests a username: anna.svensson for Anna Svensson.
func SuggestUID(given, surname string) string {
	clean := func(s string) string {
		s = strings.ToLower(Transliterate(s))
		var b strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			} else if r == '-' || r == ' ' {
				b.WriteRune('-')
			}
		}
		return strings.Trim(b.String(), "-")
	}
	given = strings.Fields(given + " ")[0] // only the first given name
	uid := clean(given) + "." + clean(surname)
	if len(uid) > 32 {
		uid = strings.TrimRight(uid[:32], ".-")
	}
	return uid
}

// Transliterate removes diacritics: Åsa Öberg -> Asa Oberg.
func Transliterate(s string) string {
	var b strings.Builder
	for _, r := range norm.NFD.String(s) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		switch r {
		case 'æ':
			b.WriteString("ae")
		case 'Æ':
			b.WriteString("AE")
		case 'ø':
			b.WriteRune('o')
		case 'Ø':
			b.WriteRune('O')
		case 'ß':
			b.WriteString("ss")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
