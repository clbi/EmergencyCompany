package sambaad

import (
	"encoding/json"
	"errors"
	"os"
	"sort"

	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// AdminsGroup är katalogens grupp vars medlemmar också blir domänadministratörer.
const AdminsGroup = "admins"

// DomainAdmins är AD:s inbyggda grupp för administratörer.
const DomainAdmins = "Domain Admins"

// State är det som synken senast tillämpat i Samba AD, så att bara
// ändringar behöver göras.
type State struct {
	Users  map[string]UserState  `json:"users"`
	Groups map[string]GroupState `json:"groups"`
}

// UserState är en synkad användare.
type UserState struct {
	GivenName   string `json:"givenName"`
	Surname     string `json:"surname"`
	DisplayName string `json:"displayName"`
	Mail        string `json:"mail,omitempty"`
	Disabled    bool   `json:"disabled"`
	NTHash      string `json:"ntHash,omitempty"`
}

// GroupState är en synkad grupp. Members är bara de medlemmar som synken
// lagt till; andra medlemmar i AD lämnas orörda.
type GroupState struct {
	// Builtin är en grupp som fanns i AD innan synken, som Domain Admins.
	// Den tas aldrig bort.
	Builtin bool     `json:"builtin,omitempty"`
	Members []string `json:"members"`
}

// LoadState läser tillståndet, eller ger ett tomt.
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

// Save sparar tillståndet.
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

// OpKind är en sorts ändring i Samba AD.
type OpKind string

// Ändringar som synken gör.
const (
	CreateUser    OpKind = "skapa användare"
	UpdateUser    OpKind = "uppdatera användare"
	SetPassword   OpKind = "sätt lösenord"
	SetNTHash     OpKind = "sätt NT-hash"
	DisableUser   OpKind = "stäng av användare"
	EnableUser    OpKind = "slå på användare"
	DeleteUser    OpKind = "ta bort användare"
	CreateGroup   OpKind = "skapa grupp"
	AddMembers    OpKind = "lägg till medlemmar"
	RemoveMembers OpKind = "ta bort medlemmar"
	DeleteGroup   OpKind = "ta bort grupp"
)

// Op är en ändring.
type Op struct {
	Kind     OpKind
	Name     string // användare eller grupp
	User     UserState
	Password string   // klartext för SetPassword
	Members  []string // för AddMembers och RemoveMembers
}

// reserved är konton och grupper i AD som synken aldrig rör, även om
// katalogen har samma namn.
var reserved = map[string]bool{
	"administrator": true, "guest": true, "krbtgt": true, JoinAccount: true,
}

// Plan räknar ut ändringarna som behövs för att Samba AD ska motsvara
// katalogen. Användare tas bort före grupper skapas, och grupper skapas
// innan medlemmar läggs till.
func Plan(want ldap.SyncData, st *State) []Op {
	var ops []Op
	wantUsers := map[string]bool{}
	for _, u := range want.Users {
		if reserved[u.UID] {
			continue
		}
		wantUsers[u.UID] = true
		us := UserState{GivenName: u.GivenName, Surname: u.Surname, DisplayName: u.DisplayName, Mail: u.Mail,
			// Utan lösenord går kontot inte att använda, så det hålls avstängt.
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

	// Grupper. Katalogens admins blir också medlemmar i Domain Admins.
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
			// Borttagna användare försvinner ur grupperna av sig själva.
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

// Apply uppdaterar tillståndet efter att en ändring gjorts.
func (s *State) Apply(op Op) {
	switch op.Kind {
	case CreateUser:
		u := op.User
		u.Disabled = true // skapas avstängd tills lösenordet är satt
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
