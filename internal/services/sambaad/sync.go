package sambaad

import (
	"encoding/json"
	"errors"
	"os"
	"sort"

	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// AdminsGroup is the directory's group whose members also become domain administrators.
const AdminsGroup = "admins"

// DomainAdmins is AD's built-in group for administrators.
const DomainAdmins = "Domain Admins"

// State is what the sync last applied in Samba AD, so that only
// changes need to be made.
type State struct {
	Users  map[string]UserState  `json:"users"`
	Groups map[string]GroupState `json:"groups"`
}

// UserState is a synced user.
type UserState struct {
	GivenName   string `json:"givenName"`
	Surname     string `json:"surname"`
	DisplayName string `json:"displayName"`
	Mail        string `json:"mail,omitempty"`
	Disabled    bool   `json:"disabled"`
	NTHash      string `json:"ntHash,omitempty"`
}

// GroupState is a synced group. Members are only the members that the sync
// has added; other members in AD are left untouched.
type GroupState struct {
	// Builtin is a group that existed in AD before the sync, like Domain Admins.
	// It is never removed.
	Builtin bool     `json:"builtin,omitempty"`
	Members []string `json:"members"`
}

// LoadState reads the state, or gives an empty one.
func LoadState(path string) (*State, error) {
	s := &State{Users: map[string]UserState{}, Groups: map[string]GroupState{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	if s.Users == nil {
		s.Users = map[string]UserState{}
	}
	if s.Groups == nil {
		s.Groups = map[string]GroupState{}
	}
	return s, nil
}

// Save saves the state.
func (s *State) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// OpKind is a kind of change in Samba AD.
type OpKind string

// Changes that the sync makes.
const (
	CreateUser    OpKind = "create user"
	UpdateUser    OpKind = "update user"
	SetPassword   OpKind = "set password"
	SetNTHash     OpKind = "set NT hash"
	DisableUser   OpKind = "disable user"
	EnableUser    OpKind = "enable user"
	DeleteUser    OpKind = "delete user"
	CreateGroup   OpKind = "create group"
	AddMembers    OpKind = "add members"
	RemoveMembers OpKind = "remove members"
	DeleteGroup   OpKind = "delete group"
)

// Op is a change.
type Op struct {
	Kind     OpKind
	Name     string // user or group
	User     UserState
	Password string   // plain text for SetPassword
	Members  []string // for AddMembers and RemoveMembers
}

// reserved are accounts and groups in AD that the sync never touches, even if
// the directory has the same name.
var reserved = map[string]bool{
	"administrator": true, "guest": true, "krbtgt": true, JoinAccount: true,
}

// Plan works out the changes needed for Samba AD to match
// the directory. Users are removed before groups are created, and groups are created
// before members are added.
func Plan(want ldap.SyncData, st *State) []Op {
	var ops []Op
	wantUsers := map[string]bool{}
	for _, u := range want.Users {
		if reserved[u.UID] {
			continue
		}
		wantUsers[u.UID] = true
		us := UserState{GivenName: u.GivenName, Surname: u.Surname, DisplayName: u.DisplayName, Mail: u.Mail,
			// Without a password the account cannot be used, so it is kept disabled.
			Disabled: u.Disabled || (u.NTHash == "" && u.Password == "")}
		old, exists := st.Users[u.UID]
		if !exists {
			ops = append(ops, Op{Kind: CreateUser, Name: u.UID, User: us})
			old = UserState{GivenName: us.GivenName, Surname: us.Surname, DisplayName: us.DisplayName, Mail: us.Mail, Disabled: true}
		} else if old.GivenName != us.GivenName || old.Surname != us.Surname || old.DisplayName != us.DisplayName || old.Mail != us.Mail {
			ops = append(ops, Op{Kind: UpdateUser, Name: u.UID, User: us})
		}
		switch {
		case u.Password != "":
			ops = append(ops, Op{Kind: SetPassword, Name: u.UID, Password: u.Password, User: UserState{NTHash: ldap.NTHash(u.Password)}})
		case u.NTHash != "" && u.NTHash != old.NTHash:
			ops = append(ops, Op{Kind: SetNTHash, Name: u.UID, User: UserState{NTHash: u.NTHash}})
		}
		if us.Disabled && !old.Disabled {
			ops = append(ops, Op{Kind: DisableUser, Name: u.UID})
		} else if !us.Disabled && old.Disabled {
			ops = append(ops, Op{Kind: EnableUser, Name: u.UID})
		}
	}

	// Groups. The directory's admins also become members of Domain Admins.
	wantGroups := map[string][]string{}
	for _, g := range want.Groups {
		if reserved[g.CN] {
			continue
		}
		var members []string
		for _, m := range g.Members {
			if wantUsers[m] {
				members = append(members, m)
			}
		}
		wantGroups[g.CN] = members
		if g.CN == AdminsGroup {
			wantGroups[DomainAdmins] = members
		}
	}
	for _, name := range sortedKeys(st.Groups) {
		gs := st.Groups[name]
		if _, ok := wantGroups[name]; ok {
			continue
		}
		if gs.Builtin {
			if len(gs.Members) > 0 {
				ops = append(ops, Op{Kind: RemoveMembers, Name: name, Members: gs.Members})
			}
			continue
		}
		ops = append(ops, Op{Kind: DeleteGroup, Name: name})
	}
	for _, uid := range sortedKeys(st.Users) {
		if !wantUsers[uid] {
			ops = append(ops, Op{Kind: DeleteUser, Name: uid})
		}
	}
	for _, name := range sortedKeys(wantGroups) {
		members := wantGroups[name]
		old, exists := st.Groups[name]
		if !exists && name != DomainAdmins {
			ops = append(ops, Op{Kind: CreateGroup, Name: name})
		}
		have := map[string]bool{}
		for _, m := range old.Members {
			have[m] = true
		}
		var add, remove []string
		wantSet := map[string]bool{}
		for _, m := range members {
			wantSet[m] = true
			if !have[m] {
				add = append(add, m)
			}
		}
		for _, m := range old.Members {
			// Removed users disappear from the groups by themselves.
			if !wantSet[m] && wantUsers[m] {
				remove = append(remove, m)
			}
		}
		sort.Strings(add)
		sort.Strings(remove)
		if len(add) > 0 {
			ops = append(ops, Op{Kind: AddMembers, Name: name, Members: add})
		}
		if len(remove) > 0 {
			ops = append(ops, Op{Kind: RemoveMembers, Name: name, Members: remove})
		}
	}
	return ops
}

// Apply updates the state after a change has been made.
func (s *State) Apply(op Op) {
	switch op.Kind {
	case CreateUser:
		u := op.User
		u.Disabled = true // created disabled until the password is set
		s.Users[op.Name] = u
	case UpdateUser:
		u := s.Users[op.Name]
		u.GivenName, u.Surname, u.DisplayName, u.Mail = op.User.GivenName, op.User.Surname, op.User.DisplayName, op.User.Mail
		s.Users[op.Name] = u
	case SetPassword, SetNTHash:
		u := s.Users[op.Name]
		u.NTHash = op.User.NTHash
		s.Users[op.Name] = u
	case DisableUser, EnableUser:
		u := s.Users[op.Name]
		u.Disabled = op.Kind == DisableUser
		s.Users[op.Name] = u
	case DeleteUser:
		delete(s.Users, op.Name)
		for name, g := range s.Groups {
			g.Members = without(g.Members, op.Name)
			s.Groups[name] = g
		}
	case CreateGroup:
		s.Groups[op.Name] = GroupState{Members: []string{}}
	case AddMembers:
		g := s.Groups[op.Name]
		if _, ok := s.Groups[op.Name]; !ok && op.Name == DomainAdmins {
			g.Builtin = true
		}
		g.Members = append(g.Members, op.Members...)
		sort.Strings(g.Members)
		s.Groups[op.Name] = g
	case RemoveMembers:
		g := s.Groups[op.Name]
		for _, m := range op.Members {
			g.Members = without(g.Members, m)
		}
		s.Groups[op.Name] = g
	case DeleteGroup:
		delete(s.Groups, op.Name)
	}
}

func without(list []string, v string) []string {
	out := list[:0:0]
	for _, x := range list {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
