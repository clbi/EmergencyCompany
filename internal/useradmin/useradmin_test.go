package useradmin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/clbi/emergencycompany/internal/csvimport"
	"github.com/clbi/emergencycompany/internal/dirclient"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

func setup(t *testing.T) (*httptest.Server, *ldap.Directory) {
	t.Helper()
	dir, err := ldap.OpenDirectory(filepath.Join(t.TempDir(), "katalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(ldap.AdminHandler(dir, nil))
	t.Cleanup(backend.Close)
	client := dirclient.New(backend.URL, nil)
	api := httptest.NewServer(Handler(Config{
		Directory: func() (Directory, error) { return client, nil },
		Domain:    func() string { return "exempel.se" },
	}))
	t.Cleanup(api.Close)
	return api, dir
}

func call(t *testing.T, method, url, body string, out any) int {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func TestNotInstalled(t *testing.T) {
	api := httptest.NewServer(Handler(Config{Directory: func() (Directory, error) { return nil, ErrNotInstalled }}))
	defer api.Close()
	var e map[string]string
	if code := call(t, "GET", api.URL+"/api/katalog/users", "", &e); code != 503 || !strings.Contains(e["error"], "not installed") {
		t.Fatalf("fick %d %v", code, e)
	}
}

func TestCreateUserWithPassword(t *testing.T) {
	api, dir := setup(t)
	var res userResult
	code := call(t, "PUT", api.URL+"/api/katalog/users/anna", `{"givenName":"Anna","surname":"Svensson","newPassword":true}`, &res)
	if code != 200 || res.Password == "" {
		t.Fatalf("fick %d %+v", code, res)
	}
	if !dir.Authenticate("anna", res.Password) {
		t.Fatal("the password does not work")
	}
	var pw map[string]string
	if code := call(t, "POST", api.URL+"/api/katalog/users/anna/password", "", &pw); code != 200 || pw["password"] == res.Password {
		t.Fatalf("new password: %d %v", code, pw)
	}
	if !dir.Authenticate("anna", pw["password"]) || dir.Authenticate("anna", res.Password) {
		t.Fatal("the password change did not take effect")
	}
	var e map[string]string
	if code := call(t, "POST", api.URL+"/api/katalog/users/missing/password", "", &e); code != 404 {
		t.Fatalf("unknown user gave %d", code)
	}
	if code := call(t, "PUT", api.URL+"/api/katalog/users/Ogiltig!", `{"givenName":"X","surname":"Y"}`, &e); code != 422 {
		t.Fatalf("invalid name gave %d", code)
	}
}

func TestImport(t *testing.T) {
	api, dir := setup(t)
	if _, err := dir.PutUser(ldap.User{UID: "befintlig", GivenName: "B", Surname: "F"}); err != nil {
		t.Fatal(err)
	}
	if _, err := dir.PutGroup(ldap.Group{CN: "ekonomi", Members: []string{"befintlig"}}); err != nil {
		t.Fatal(err)
	}
	csv := "Förnamn;Efternamn;Användarnamn;Grupper\nAnna;Svensson;;ekonomi\nÖrjan;Åberg;;ekonomi, ledning\nB;F;befintlig;\n;Saknar;;\n"
	var rows []csvimport.Row
	if code := call(t, "POST", api.URL+"/api/katalog/import/preview", csv, &rows); code != 200 || len(rows) != 4 {
		t.Fatalf("preview: %d %+v", code, rows)
	}
	if rows[1].UID != "orjan.aberg" || rows[1].Mail != "orjan.aberg@exempel.se" {
		t.Fatalf("row 2: %+v", rows[1])
	}
	if rows[2].OK() || rows[3].OK() {
		t.Fatalf("rows 3 and 4 should have errors: %+v", rows[2:])
	}
	b, _ := json.Marshal(rows)
	var res []ImportResult
	if code := call(t, "POST", api.URL+"/api/katalog/import", string(b), &res); code != 200 || len(res) != 4 {
		t.Fatalf("import: %d %+v", code, res)
	}
	pwRE := regexp.MustCompile(`^[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}$`)
	for _, r := range res[:2] {
		if r.Error != "" || !pwRE.MatchString(r.Password) || !dir.Authenticate(r.UID, r.Password) {
			t.Fatalf("rad %d: %+v", r.Line, r)
		}
	}
	if res[2].Error == "" || res[3].Error == "" || res[2].Password != "" {
		t.Fatalf("felrader: %+v", res[2:])
	}
	groups := map[string][]string{}
	for _, g := range dir.Groups() {
		groups[g.CN] = g.Members
	}
	if strings.Join(groups["ekonomi"], ",") != "anna.svensson,befintlig,orjan.aberg" || strings.Join(groups["ledning"], ",") != "orjan.aberg" {
		t.Fatalf("grupper: %v", groups)
	}
}
