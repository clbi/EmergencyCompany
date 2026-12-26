package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// syncEvery is how often the people and groups are read from the directory. A
// disabled account is signed out within this time.
const syncEvery = 2 * time.Minute

// person is someone in the directory who has a mailbox and is not disabled.
type person struct {
	uid, name, title string
	// mailbox is what the mail server knows the account by. addresses are the
	// ones that are used; emails are sent from the first.
	mailbox   string
	addresses []string
	// number is the account's uidNumber, which tells a new person from an
	// earlier one with the same user name.
	number int
}

// group is a group with a shared mailbox.
type group struct {
	name, mailbox      string
	addresses, members []string
}

// staff is everyone in the directory.
type staff struct {
	people map[string]person // by uid
	groups []group
	// addresses are those of every mailbox, also of people who are disabled.
	addresses map[string][]string
}

// directory reads the directory.
type directory interface {
	Read() (*staff, error)
}

type ldapDirectory struct {
	cfg      Directory
	password string
	tls      *tls.Config
}

func (d *ldapDirectory) Read() (*staff, error) {
	conn, err := goldap.DialURL(d.cfg.URL, goldap.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}), goldap.DialWithTLSConfig(d.tls))
	if err != nil {
		return nil, fmt.Errorf("cannot reach the directory: %w", err)
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(10 * time.Second)
	if err := conn.Bind(d.cfg.BindDN, d.password); err != nil {
		return nil, fmt.Errorf("the directory: the service account: %w", err)
	}
	search := func(ou, filter string, attrs ...string) ([]*goldap.Entry, error) {
		res, err := conn.Search(goldap.NewSearchRequest("ou="+ou+","+d.cfg.BaseDN, goldap.ScopeSingleLevel, goldap.NeverDerefAliases, 0, 10, false, filter, attrs, nil))
		if err != nil {
			return nil, fmt.Errorf("the directory: %w", err)
		}
		return res.Entries, nil
	}
	out := &staff{people: map[string]person{}, addresses: map[string][]string{}}
	es, err := search("people", "(objectClass=person)", "uid", "uidNumber", "cn", "title", "nsAccountLock", "ecMailbox", "ecMailAlias")
	if err != nil {
		return nil, err
	}
	for _, e := range es {
		p := person{uid: e.GetAttributeValue("uid"), name: e.GetAttributeValue("cn"), title: e.GetAttributeValue("title"),
			mailbox: e.GetAttributeValue("ecMailbox"), addresses: e.GetAttributeValues("ecMailAlias")}
		p.number, _ = strconv.Atoi(e.GetAttributeValue("uidNumber"))
		if p.mailbox == "" || len(p.addresses) == 0 {
			continue
		}
		out.addresses[p.mailbox] = p.addresses
		if !strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true") {
			out.people[p.uid] = p
		}
	}
	if es, err = search("groups", "(objectClass=posixGroup)", "cn", "memberUid", "ecMailbox", "ecMailAlias"); err != nil {
		return nil, err
	}
	for _, e := range es {
		g := group{name: e.GetAttributeValue("cn"), mailbox: e.GetAttributeValue("ecMailbox"), addresses: e.GetAttributeValues("ecMailAlias"),
			members: e.GetAttributeValues("memberUid")}
		if g.mailbox != "" && len(g.addresses) > 0 {
			out.groups = append(out.groups, g)
			out.addresses[g.mailbox] = g.addresses
		}
	}
	return out, nil
}

// sync reads the directory. If it does not answer the webmail goes on with what
// it knows.
func (s *server) sync() error {
	s.syncing.Lock()
	defer s.syncing.Unlock()
	st, err := s.dir.Read()
	if err != nil {
		return err
	}
	// A new company has nobody in the directory yet. Later on an empty list is
	// a fault, and would sign everyone out.
	if old := s.people.Load(); old != nil && len(old.people) > 0 && len(st.people) == 0 {
		return errors.New("the directory is empty")
	}
	s.people.Store(st)
	if s.status().Ready {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.admin.setAddresses(ctx, s.cfg.noReply(), st.addresses); err != nil {
			s.log.Error("the addresses of the mailboxes could not be updated", "error", err)
		}
	}
	return nil
}

func (s *server) syncLoop(ctx context.Context, every time.Duration) {
	failed := false
	for {
		err := s.sync()
		switch {
		case err != nil && !failed:
			s.log.Error("the directory could not be read; the webmail goes on with the people it knows", "error", err)
		case err == nil && failed:
			s.log.Info("the directory can be read again")
		}
		failed = err != nil
		wait := every
		if failed {
			wait = min(every, 15*time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// person is the account with that user name, if it may use the webmail.
func (s *server) person(uid string) (person, bool) {
	st := s.people.Load()
	if st == nil {
		return person{}, false
	}
	p, ok := st.people[uid]
	return p, ok
}

// groupsOf are the groups whose mailboxes the person shares.
func (s *server) groupsOf(uid string) []group {
	var out []group
	if st := s.people.Load(); st != nil {
		for _, g := range st.groups {
			if slices.Contains(g.members, uid) {
				out = append(out, g)
			}
		}
	}
	return out
}

// session is someone who is signed in.
type session struct {
	uid     string
	number  int
	expires time.Time
}

// sessions keeps who is signed in, in memory. The person must still be in the
// directory, and be the same person as the one who signed in.
type sessions struct {
	s  *server
	mu sync.Mutex
	m  map[string]session
}

// SaveSession reads the directory, since the account may be new, or have had
// another owner until just now.
func (x *sessions) SaveSession(id, uid string, expires time.Time) error {
	failed := x.s.sync()
	p, ok := x.s.person(uid)
	if !ok {
		if failed != nil {
			return failed
		}
		return errors.New("the account is not in the directory, or is disabled")
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	now := time.Now()
	for k, v := range x.m {
		if now.After(v.expires) {
			delete(x.m, k)
		}
	}
	x.m[id] = session{uid, p.number, expires}
	return nil
}

func (x *sessions) Session(id string) (string, error) {
	x.mu.Lock()
	v, ok := x.m[id]
	x.mu.Unlock()
	if !ok || time.Now().After(v.expires) {
		return "", nil
	}
	if p, ok := x.s.person(v.uid); !ok || p.number != v.number {
		return "", x.DeleteSession(id)
	}
	return v.uid, nil
}

func (x *sessions) DeleteSession(id string) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	delete(x.m, id)
	return nil
}
