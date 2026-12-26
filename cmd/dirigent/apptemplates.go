package main

import (
	"cmp"
	"errors"
	"net/mail"
	"regexp"

	"github.com/clbi/emergencycompany/internal/company"
	"github.com/clbi/emergencycompany/internal/conductor"
)

// appTemplate is an app that the Apps page adds ready-made: the app, its
// database, its secrets and its sign-in with the company account. What it
// adds are ordinary apps in the company description, which can be changed there.
type appTemplate struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Source      string `json:"source"`
	// Name is the suggested name, and so the web address.
	Name string `json:"name"`
	// image is the app's image and prefix the start of its variables' names.
	image, prefix string
}

// templateInput is what the person fills in.
type templateInput struct {
	Name string `json:"name"`
	// Admin is the e-mail address of the app's first administrator.
	Admin string `json:"admin"`
	Host  string `json:"host"`
}

// templateDB is the database image: the version the apps are developed
// against. It is on the USB stick (image/avbilder.txt), so that no registry
// has to answer before the database starts.
const templateDB = "docker.io/library/postgres:16-alpine"

// Both apps are one Go program with everything in PostgreSQL, files too.
// They publish no versions yet, so they follow their main branch.
var appTemplates = []*appTemplate{
	{ID: "prowiki", Title: "ProWiki", Description: "Wiki for the company's documentation, with cases, contracts and customers.",
		Source: "https://github.com/clbi/ProWiki", Name: "wiki", image: "ghcr.io/clbi/prowiki:main", prefix: "PROWIKI_"},
	{ID: "tootithr", Title: "TootitHR", Description: "HR system: staff register, absence, onboarding and documents.",
		Source: "https://github.com/clbi/TootitHR", Name: "hr", image: "ghcr.io/clbi/tootithr:main", prefix: "TOOTITHR_"},
}

var templateNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,25}[a-z0-9]$`)

// fromTemplate makes the template's apps and their secrets. The secrets are
// kept if they exist: the data of an app that was removed needs them.
func (env *Env) fromTemplate(t *appTemplate, in templateInput) ([]company.App, error) {
	if !templateNameRE.MatchString(in.Name) {
		return nil, errors.New("give the app a name of 2 to 27 characters: a–z, 0–9 and hyphens")
	}
	if a, err := mail.ParseAddress(in.Admin); err != nil || a.Address != in.Admin {
		return nil, errors.New("give the e-mail address of the first administrator, as it is on the Users page")
	}
	domain := env.savedAnswer(conductor.QDomain)
	if domain == "" {
		return nil, errors.New("the company has no domain yet; answer the plan's first questions")
	}
	db := in.Name + "-db"
	pw, err := env.Secrets.get(appSecretPrefix+in.Name+".db", conductor.RandomSecret)
	if err != nil {
		return nil, err
	}
	if _, err := env.Secrets.get(appSecretPrefix+in.Name+".key", conductor.RandomSecret); err != nil {
		return nil, err
	}
	url := "postgres://" + t.ID + ":" + pw + "@" + db + ":5432/" + t.ID + "?sslmode=disable"
	if _, err := env.Secrets.set(appSecretPrefix+in.Name+".db-url", url); err != nil {
		return nil, err
	}
	app := company.App{Name: in.Name, Image: t.image, Port: 8080, Host: in.Host,
		SignIn: &company.AppSignIn{Redirects: []string{"/auth/callback/company"}}}
	app.Env = map[string]string{
		t.prefix + "BASE_URL":               "https://" + in.Name + "." + domain,
		t.prefix + "BOOTSTRAP_ADMIN_EMAIL":  in.Admin,
		t.prefix + "OIDC_PROVIDERS":         "company",
		t.prefix + "OIDC_COMPANY_TYPE":      "generic",
		t.prefix + "OIDC_COMPANY_NAME":      cmp.Or(env.savedAnswer(conductor.QCompanyName), "the company account"),
		t.prefix + "OIDC_COMPANY_ISSUER":    "https://" + string(conductor.SvcID) + "." + domain,
		t.prefix + "OIDC_COMPANY_CLIENT_ID": appWorkload(in.Name),
		t.prefix + "OIDC_COMPANY_SCOPES":    "openid profile email groups",
		// Go reads the CAs from here: the image's own and the company's.
		"SSL_CERT_DIR": "/etc/ssl/certs:/etc/ec",
	}
	app.Secrets = map[string]string{
		t.prefix + "DATABASE_URL":               in.Name + ".db-url",
		t.prefix + "SECRET_KEY":                 in.Name + ".key",
		t.prefix + "OIDC_COMPANY_CLIENT_SECRET": app.SignInSecret(),
	}
	return []company.App{app, {Name: db, Image: templateDB, Data: "/var/lib/postgresql/data", Host: in.Host,
		Env:     map[string]string{"POSTGRES_USER": t.ID, "POSTGRES_DB": t.ID},
		Secrets: map[string]string{"POSTGRES_PASSWORD": in.Name + ".db"}}}, nil
}
