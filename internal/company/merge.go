package company

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Conflict is an item that has been changed differently on both sides.
type Conflict struct{ Paths []string }

func (k *Conflict) Error() string {
	return "the same thing has been changed on both sides: " + strings.Join(k.Paths, ", ")
}

// Merge does a three-way merge of two versions, ours and theirs, that
// both start from base. It compares fields and items in the lists (a user,
// a DNS record) and not lines, so two changes of different items never
// collide. If the same item has been changed differently on both sides a *Krock is given.
func Merge(base, ours, theirs *Description) (*Description, error) {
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
		return nil, &Conflict{Paths: krockar}
	}
	return unflatten(out)
}

// flatten turns the file into a flat table: one field or one item in a list
// per key.
func flatten(f *Description) map[string]string {
	if f == nil {
		f = New()
	}
	m := map[string]string{"version": strconv.Itoa(f.Version)}
	for _, fl := range Answers {
		if v := fl.Get(f); v != "" {
			m[fl.Path] = v
		}
	}
	if f.Backup.Time != "" {
		m["backup.time"] = f.Backup.Time
	}
	if f.WAF.Mode != "" {
		m["waf.mode"] = f.WAF.Mode
	}
	for n, mode := range f.WAF.Apps {
		m["waf.apps/"+n] = mode
	}
	put := func(prefix, key string, v any) {
		b, _ := json.Marshal(v)
		m[prefix+"/"+key] = string(b)
	}
	for _, p := range f.DNS.Records {
		put("dns.records", p.Name+" "+p.Type+" "+p.Value, p)
	}
	for _, p := range f.Firewall.Open {
		put("firewall.open", fmt.Sprintf("%s/%d", p.Proto, p.Port), p)
	}
	for _, v := range f.Hosts {
		put("hosts", v.Name, v)
	}
	for _, a := range f.Apps {
		put("apps", a.Name, a)
	}
	for _, g := range f.Groups {
		put("groups", g.Name, g)
	}
	for _, a := range f.Users {
		put("users", a.Username, a)
	}
	for _, h := range f.Secrets {
		m["hemligheter/"+h] = h
	}
	for _, d := range f.VPN.Devices {
		put("vpn.devices", d.key(), d)
	}
	for _, d := range f.Backup.Disks {
		m["backup.disks/"+d] = d
	}
	if c := f.Clients; c != nil {
		// The policy's parts merge separately, and the programs one by one.
		m["clients"] = "{}"
		js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
		m["clients.updates"] = js(c.Updates)
		if len(c.Registry) > 0 {
			m["clients.registry"] = js(c.Registry)
		}
		if c.CheckinMinutes != 0 {
			m["clients.checkinMinutes"] = strconv.Itoa(c.CheckinMinutes)
		}
		for _, p := range c.Programs {
			put("clients.programs", p.key(), p)
		}
		for _, id := range c.Apps {
			m["clients.apps/"+id] = id
		}
		for _, id := range c.UbuntuApps {
			m["clients.ubuntuApps/"+id] = id
		}
	}
	return m
}

func unflatten(m map[string]string) (*Description, error) {
	f := New()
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
		case k == "backup.time":
			f.Backup.Time = v
		case k == "waf.mode":
			f.WAF.Mode = v
		case k == "clients":
			f.clients()
		case k == "clients.updates":
			err = json.Unmarshal([]byte(v), &f.clients().Updates)
		case k == "clients.registry":
			err = json.Unmarshal([]byte(v), &f.clients().Registry)
		case k == "clients.checkinMinutes":
			f.clients().CheckinMinutes, err = strconv.Atoi(v)
		case !list:
			fl, ok := fieldForPath(k)
			if !ok {
				return nil, fmt.Errorf("unknown field %s", k)
			}
			fl.Set(f, v)
		case prefix == "dns.records":
			var p DNSPost
			err = json.Unmarshal([]byte(v), &p)
			f.DNS.Records = append(f.DNS.Records, p)
		case prefix == "firewall.open":
			var p Port
			err = json.Unmarshal([]byte(v), &p)
			f.Firewall.Open = append(f.Firewall.Open, p)
		case prefix == "apps":
			var x App
			err = json.Unmarshal([]byte(v), &x)
			f.Apps = append(f.Apps, x)
		case prefix == "waf.apps":
			if f.WAF.Apps == nil {
				f.WAF.Apps = map[string]string{}
			}
			f.WAF.Apps[strings.TrimPrefix(k, "waf.apps/")] = v
		case prefix == "hosts":
			var x Host
			err = json.Unmarshal([]byte(v), &x)
			f.Hosts = append(f.Hosts, x)
		case prefix == "groups":
			var x Group
			err = json.Unmarshal([]byte(v), &x)
			f.Groups = append(f.Groups, x)
		case prefix == "users":
			var x User
			err = json.Unmarshal([]byte(v), &x)
			f.Users = append(f.Users, x)
		case prefix == "secrets":
			f.Secrets = append(f.Secrets, v)
		case prefix == "vpn.devices":
			var x VPNDevice
			err = json.Unmarshal([]byte(v), &x)
			f.VPN.Devices = append(f.VPN.Devices, x)
		case prefix == "backup.disks":
			f.Backup.Disks = append(f.Backup.Disks, v)
		case prefix == "clients.programs":
			var x Program
			err = json.Unmarshal([]byte(v), &x)
			c := f.clients()
			c.Programs = append(c.Programs, x)
		case prefix == "clients.apps":
			c := f.clients()
			c.Apps = append(c.Apps, v)
		case prefix == "clients.ubuntuApps":
			c := f.clients()
			c.UbuntuApps = append(c.UbuntuApps, v)
		default:
			return nil, fmt.Errorf("unknown field %s", k)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
	}
	return f, nil
}

// clients gives the client policy, created if it is missing.
func (f *Description) clients() *ClientPolicy {
	if f.Clients == nil {
		f.Clients = &ClientPolicy{}
	}
	return f.Clients
}

func fieldForPath(p string) (Field, bool) {
	for _, fl := range Answers {
		if fl.Path == p {
			return fl, true
		}
	}
	return Field{}, false
}
