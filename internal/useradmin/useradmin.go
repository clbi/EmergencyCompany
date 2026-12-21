// Package useradmin är GUI:ts API för användare och grupper. Det skickar
// vidare till katalogens admin-API och sköter det som hör hemma i
// dirigenten: lösenordsgenerering och CSV-import.
package useradmin

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"sort"
	"strings"

	"github.com/clbi/emergencycompany/internal/csvimport"
	"github.com/clbi/emergencycompany/internal/dirclient"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

// ErrNotInstalled betyder att katalogen inte är driftsatt än.
var ErrNotInstalled = errors.New("the directory is not installed yet, wait until the plan's directory step is done")

// Directory är det API:t behöver av katalogen; *dirclient.Client uppfyller det.
type Directory interface {
	Users(ctx context.Context) ([]ldap.User, error)
	PutUser(ctx context.Context, u ldap.User) (ldap.User, error)
	SetPassword(ctx context.Context, uid, password string) error
	DeleteUser(ctx context.Context, uid string) error
	Groups(ctx context.Context) ([]ldap.Group, error)
	PutGroup(ctx context.Context, g ldap.Group) (ldap.Group, error)
	DeleteGroup(ctx context.Context, cn string) error
}

// Config styr API:t.
type Config struct {
	// Directory returnerar katalogen eller ErrNotInstalled.
	Directory func() (Directory, error)
	// Domain returnerar företagets domän, för att föreslå e-postadresser.
	Domain func() string
}

// Handler returnerar API:t, monterat under /api/katalog/.
func Handler(c Config) http.Handler {
	mux := http.NewServeMux()
	h := func(pattern string, fn func(ctx context.Context, d Directory, r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			d, err := c.Directory()
			if err != nil {
				writeError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			out, err := fn(r.Context(), d, r)
			if err != nil {
				writeError(w, statusOf(err), err.Error())
				return
			}
			if out == nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
	}

	h("GET /api/katalog/status", func(context.Context, Directory, *http.Request) (any, error) {
		return map[string]bool{"installed": true}, nil
	})
	h("GET /api/katalog/users", func(ctx context.Context, d Directory, _ *http.Request) (any, error) {
		return d.Users(ctx)
	})
	h("PUT /api/katalog/users/{uid}", func(ctx context.Context, d Directory, r *http.Request) (any, error) {
		var body struct {
			ldap.User
			// NewPassword ber dirigenten generera ett startlösenord.
			NewPassword bool `json:"newPassword"`
		}
		if err := decode(r, &body); err != nil {
			return nil, err
		}
		body.UID = r.PathValue("uid")
		u, err := d.PutUser(ctx, body.User)
		if err != nil {
			return nil, err
		}
		res := userResult{User: u}
		if body.NewPassword {
			if res.Password, err = setNewPassword(ctx, d, u.UID); err != nil {
				return nil, err
			}
		}
		return res, nil
	})
	h("POST /api/katalog/users/{uid}/password", func(ctx context.Context, d Directory, r *http.Request) (any, error) {
		pw, err := setNewPassword(ctx, d, r.PathValue("uid"))
		if err != nil {
			return nil, err
		}
		return map[string]string{"password": pw}, nil
	})
	h("DELETE /api/katalog/users/{uid}", func(ctx context.Context, d Directory, r *http.Request) (any, error) {
		return nil, d.DeleteUser(ctx, r.PathValue("uid"))
	})
	h("GET /api/katalog/groups", func(ctx context.Context, d Directory, _ *http.Request) (any, error) {
		return d.Groups(ctx)
	})
	h("PUT /api/katalog/groups/{cn}", func(ctx context.Context, d Directory, r *http.Request) (any, error) {
		var g ldap.Group
		if err := decode(r, &g); err != nil {
			return nil, err
		}
		g.CN = r.PathValue("cn")
		return d.PutGroup(ctx, g)
	})
	h("DELETE /api/katalog/groups/{cn}", func(ctx context.Context, d Directory, r *http.Request) (any, error) {
		return nil, d.DeleteGroup(ctx, r.PathValue("cn"))
	})
	h("POST /api/katalog/import/preview", func(ctx context.Context, d Directory, r *http.Request) (any, error) {
		domain := ""
		if c.Domain != nil {
			domain = c.Domain()
		}
		rows, err := csvimport.Parse(http.MaxBytesReader(nil, r.Body, 10<<20), domain)
		if err != nil {
			return nil, badRequest(err.Error())
		}
		existing, err := d.Users(ctx)
		if err != nil {
			return nil, err
		}
		markExisting(rows, existing)
		return rows, nil
	})
	h("POST /api/katalog/import", func(ctx context.Context, d Directory, r *http.Request) (any, error) {
		var rows []csvimport.Row
		if err := decode(r, &rows); err != nil {
			return nil, err
		}
		return Import(ctx, d, rows)
	})
	return mux
}

type userResult struct {
	ldap.User
	Password string `json:"password,omitempty"`
}

// markExisting lägger till ett fel på rader vars användarnamn redan finns.
func markExisting(rows []csvimport.Row, existing []ldap.User) {
	have := map[string]bool{}
	for _, u := range existing {
		have[u.UID] = true
	}
	for i := range rows {
		if rows[i].UID != "" && have[rows[i].UID] {
			rows[i].Errors = append(rows[i].Errors, "the user already exists in the directory")
		}
	}
}

// ImportResult är utfallet för en rad.
type ImportResult struct {
	Line     int    `json:"line"`
	UID      string `json:"uid"`
	Name     string `json:"name"`
	Password string `json:"password,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Import skapar användarna i rows med genererade lösenord och lägger dem i
// sina grupper. Grupper som inte finns skapas. Rader med fel hoppas över.
func Import(ctx context.Context, d Directory, rows []csvimport.Row) ([]ImportResult, error) {
	existing, err := d.Users(ctx)
	if err != nil {
		return nil, err
	}
	markExisting(rows, existing)
	members := map[string][]string{}
	var out []ImportResult
	for _, row := range rows {
		res := ImportResult{Line: row.Line, UID: row.UID, Name: strings.TrimSpace(row.GivenName + " " + row.Surname)}
		if !row.OK() {
			res.Error = strings.Join(row.Errors, "; ")
			out = append(out, res)
			continue
		}
		_, err := d.PutUser(ctx, ldap.User{UID: row.UID, GivenName: row.GivenName, Surname: row.Surname, Mail: row.Mail})
		if err == nil {
			res.Password, err = setNewPassword(ctx, d, row.UID)
		}
		if err != nil {
			res.Error = err.Error()
			out = append(out, res)
			continue
		}
		for _, g := range row.Groups {
			members[g] = append(members[g], row.UID)
		}
		out = append(out, res)
	}

	groups, err := d.Groups(ctx)
	if err != nil {
		return out, err
	}
	byName := map[string]ldap.Group{}
	for _, g := range groups {
		byName[g.CN] = g
	}
	names := make([]string, 0, len(members))
	for g := range members {
		names = append(names, g)
	}
	sort.Strings(names)
	for _, name := range names {
		g, ok := byName[name]
		if !ok {
			g = ldap.Group{CN: name}
		}
		g.Members = append(g.Members, members[name]...)
		if _, err := d.PutGroup(ctx, g); err != nil {
			for i := range out {
				if contains(members[name], out[i].UID) && out[i].Error == "" {
					out[i].Error = "could not be added to the group " + name + ": " + err.Error()
				}
			}
		}
	}
	return out, nil
}

func setNewPassword(ctx context.Context, d Directory, uid string) (string, error) {
	pw := GeneratePassword()
	if err := d.SetPassword(ctx, uid, pw); err != nil {
		return "", err
	}
	return pw, nil
}

// alphabet saknar tecken som är lätta att förväxla (0/o, 1/l/i).
const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"

// GeneratePassword ger ett slumpat lösenord som är lätt att läsa upp och
// skriva av, till exempel "k7dm-wq3p-xa9t" (ungefär 59 bitar).
func GeneratePassword() string {
	var b strings.Builder
	for i := range 12 {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			panic(err) // crypto/rand fallerar inte på Linux
		}
		b.WriteByte(alphabet[n.Int64()])
	}
	return b.String()
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string { return e.msg }

func badRequest(msg string) error { return &httpError{http.StatusBadRequest, msg} }

func statusOf(err error) int {
	var he *httpError
	if errors.As(err, &he) {
		return he.code
	}
	var de *dirclient.Error
	if errors.As(err, &de) {
		return de.Status
	}
	return http.StatusBadGateway
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(v); err != nil {
		return badRequest("invalid request")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
