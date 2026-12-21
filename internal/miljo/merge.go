package miljo

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Krock is an item that has been changed differently on both sides.
type Krock struct{ Sokvagar []string }

func (k *Krock) Error() string {
	return "the same thing has been changed on both sides: " + strings.Join(k.Sokvagar, ", ")
}

// Merge does a three-way merge of two versions, ours and theirs, that
// both start from base. It compares fields and items in the lists (a user,
// a DNS record) and not lines, so two changes of different items never
// collide. If the same item has been changed differently on both sides a *Krock is given.
func Merge(base, ours, theirs *Foretaget) (*Foretaget, error) {
	b, o, t := flatten(base), flatten(ours), flatten(theirs)
	out := map[string]string{}
	var krockar []string
	keys := map[string]bool{}
	for _, m := range []map[string]string{b, o, t} {
		for k := range m {
			keys[k] = true
		}
	}
	for k := range keys {
		bv, bok := b[k]
		ov, ook := o[k]
		tv, tok := t[k]
		switch {
		case ook == tok && ov == tv:
			if ook {
				out[k] = ov
			}
		case ook == bok && ov == bv:
			if tok {
				out[k] = tv
			}
		case tok == bok && tv == bv:
			if ook {
				out[k] = ov
			}
		default:
			krockar = append(krockar, strings.Replace(k, "/", ".", 1))
		}
	}
	if len(krockar) > 0 {
		slices.Sort(krockar)
		return nil, &Krock{Sokvagar: krockar}
	}
	return unflatten(out)
}

// flatten turns the file into a flat table: one field or one item in a list
// per key.
func flatten(f *Foretaget) map[string]string {
	if f == nil {
		f = Ny()
	}
	m := map[string]string{"version": strconv.Itoa(f.Version)}
	for _, fl := range Svar {
		if v := fl.Get(f); v != "" {
			m[fl.Sokvag] = v
		}
	}
	if f.Backup.Klockslag != "" {
		m["backup.klockslag"] = f.Backup.Klockslag
	}
	put := func(prefix, key string, v any) {
		b, _ := json.Marshal(v)
		m[prefix+"/"+key] = string(b)
	}
	for _, p := range f.DNS.Poster {
		put("dns.poster", p.Namn+" "+p.Typ+" "+p.Varde, p)
	}
	for _, p := range f.Brandvagg.Oppna {
		put("brandvagg.oppna", fmt.Sprintf("%s/%d", p.Proto, p.Port), p)
	}
	for _, v := range f.Varder {
		put("varder", v.Namn, v)
	}
	for _, g := range f.Grupper {
		put("grupper", g.Namn, g)
	}
	for _, a := range f.Anvandare {
		put("anvandare", a.Anvandarnamn, a)
	}
	for _, h := range f.Hemligheter {
		m["hemligheter/"+h] = h
	}
	return m
}

func unflatten(m map[string]string) (*Foretaget, error) {
	f := Ny()
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := m[k]
		prefix, _, list := strings.Cut(k, "/")
		var err error
		switch {
		case k == "version":
			f.Version, err = strconv.Atoi(v)
		case k == "backup.klockslag":
			f.Backup.Klockslag = v
		case !list:
			fl, ok := faltForSokvag(k)
			if !ok {
				return nil, fmt.Errorf("unknown field %s", k)
			}
			fl.Set(f, v)
		case prefix == "dns.poster":
			var p DNSPost
			err = json.Unmarshal([]byte(v), &p)
			f.DNS.Poster = append(f.DNS.Poster, p)
		case prefix == "brandvagg.oppna":
			var p Port
			err = json.Unmarshal([]byte(v), &p)
			f.Brandvagg.Oppna = append(f.Brandvagg.Oppna, p)
		case prefix == "varder":
			var x Vard
			err = json.Unmarshal([]byte(v), &x)
			f.Varder = append(f.Varder, x)
		case prefix == "grupper":
			var x Grupp
			err = json.Unmarshal([]byte(v), &x)
			f.Grupper = append(f.Grupper, x)
		case prefix == "anvandare":
			var x Anvandare
			err = json.Unmarshal([]byte(v), &x)
			f.Anvandare = append(f.Anvandare, x)
		case prefix == "hemligheter":
			f.Hemligheter = append(f.Hemligheter, v)
		default:
			return nil, fmt.Errorf("unknown field %s", k)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
	}
	return f, nil
}

func faltForSokvag(p string) (Falt, bool) {
	for _, fl := range Svar {
		if fl.Sokvag == p {
			return fl, true
		}
	}
	return Falt{}, false
}
