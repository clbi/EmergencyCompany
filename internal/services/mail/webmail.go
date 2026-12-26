package mail

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/weblogin"
)

// The webmail (ADR 0046). The page talks to the API here, and the API to the
// mail server over JMAP (RFC 8621) as the person who is signed in. The mail
// server decides what the person may see and change, so an account or email in
// a request does not have to be checked here first.

const (
	cookie     = "ec_mail"
	sessionTTL = 12 * time.Hour
	// maxJSON is the largest request, apart from files.
	maxJSON = 2 << 20
	// pageSize is how many emails the list gets at a time.
	pageSize = 50
)

//go:embed static
var static embed.FS

var page = template.Must(template.ParseFS(static, "static/webmail.html"))

// badRequest is an error that the person can do something about.
type badRequest string

func (e badRequest) Error() string { return string(e) }

var errGone = errors.New("the email is no longer there")

func (s *server) web() http.Handler {
	mux := http.NewServeMux()
	s.auth.Register(mux)
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /{$}", s.auth.Page(s.start))
	mux.HandleFunc("GET /signed-out", func(w http.ResponseWriter, _ *http.Request) {
		weblogin.SecurityHeaders(w.Header())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Signed out</title><p>You are signed out of the webmail. <a href="/">Sign in again</a>.</p>`)
	})
	mux.HandleFunc("GET /static/{file}", asset)
	mux.HandleFunc("GET /api/state", s.request(s.state))
	mux.HandleFunc("GET /api/people", s.request(s.addressBook))
	mux.HandleFunc("GET /api/messages", s.request(s.list))
	mux.HandleFunc("GET /api/message", s.request(s.message))
	mux.HandleFunc("POST /api/change", s.request(s.change))
	mux.HandleFunc("POST /api/empty", s.request(s.empty))
	mux.HandleFunc("POST /api/folders", s.request(s.createFolder))
	mux.HandleFunc("PUT /api/folders", s.request(s.renameFolder))
	mux.HandleFunc("DELETE /api/folders", s.request(s.deleteFolder))
	mux.HandleFunc("POST /api/files", s.request(s.upload))
	mux.HandleFunc("POST /api/drafts", s.request(s.saveDraft))
	mux.HandleFunc("POST /api/send", s.request(s.send))
	mux.HandleFunc("PUT /api/signature", s.request(s.signature))
	mux.HandleFunc("GET /body", s.view(s.body))
	mux.HandleFunc("GET /attachment", s.view(s.attachment))
	return mux
}

// healthz answers OK when the mail server has its settings and people can sign in.
func (s *server) healthz(w http.ResponseWriter, _ *http.Request) {
	if st := s.status(); !st.Ready {
		http.Error(w, st.Problem, http.StatusServiceUnavailable)
		return
	}
	if s.people.Load() == nil {
		http.Error(w, "the directory has not been read yet, see the log", http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ok")
}

func (s *server) start(w http.ResponseWriter, _ *http.Request) {
	var buf bytes.Buffer
	if err := page.Execute(&buf, struct{ Company string }{s.cfg.Company}); err != nil {
		s.log.Error("the page", "error", err)
		http.Error(w, "Something went wrong.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func asset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	b, err := static.ReadFile(path.Join("static", path.Base(name)))
	if err != nil || strings.HasSuffix(name, ".html") {
		http.NotFound(w, r)
		return
	}
	weblogin.SecurityHeaders(w.Header())
	w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(name)))
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

type handler func(w http.ResponseWriter, r *http.Request, p person) error

// request is for the page's own requests, which are answered with JSON.
func (s *server) request(fn handler) http.HandlerFunc {
	return s.auth.API(func(w http.ResponseWriter, r *http.Request, uid string) {
		if code, msg := s.serve(w, r, uid, fn); msg != "" {
			weblogin.WriteJSON(w, code, map[string]string{"error": msg})
		}
	})
}

// view is for what the browser opens by itself: the email in its frame, and files.
func (s *server) view(fn handler) http.HandlerFunc {
	return s.auth.Page(func(w http.ResponseWriter, r *http.Request) {
		if code, msg := s.serve(w, r, s.auth.User(r), fn); msg != "" {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'self'; sandbox")
			http.Error(w, msg, code)
		}
	})
}

// serve runs fn, and gives what to answer when it fails.
func (s *server) serve(w http.ResponseWriter, r *http.Request, uid string, fn handler) (int, string) {
	p, ok := s.person(uid)
	if !ok {
		return http.StatusUnauthorized, "not signed in, reload the page"
	}
	if !s.status().Ready {
		return http.StatusServiceUnavailable, "The mail server is starting. Try again in a while."
	}
	err := fn(w, r, p)
	var bad badRequest
	var refused *jmapError
	switch {
	case err == nil:
		return 0, ""
	case errors.As(err, &bad):
		return http.StatusBadRequest, bad.Error()
	case errors.Is(err, errGone):
		return http.StatusNotFound, "The email is no longer there."
	case errors.As(err, &refused):
		if msg := refused.explain(); msg != "" {
			return http.StatusConflict, msg
		}
	case r.Context().Err() != nil:
		return http.StatusServiceUnavailable, "The request was cancelled."
	}
	s.log.Error("a request failed", "user", uid, "path", r.URL.Path, "error", err)
	return http.StatusBadGateway, "The mail server did not do what was asked. Try again in a while."
}

// explain says in plain words why the mail server refused, or "" if the person
// can do nothing about it.
func (e *jmapError) explain() string {
	switch e.Type {
	case "accountNotFound", "accountNotSupportedByMethod", "forbidden", "accountReadOnly":
		return "You do not have access to that mailbox."
	case "notFound", "blobNotFound":
		return "It is no longer there. Someone may have moved or deleted it."
	case "mailboxHasEmail":
		return "There are emails in the folder. Move or delete them first."
	case "mailboxHasChild":
		return "There are folders in the folder. Delete them first."
	case "overQuota":
		return "The mailbox is full. Delete some emails and try again."
	case "limit", "rateLimit":
		return "That was too much at once. Wait a while and try again."
	case "tooLarge":
		return "The email is too large."
	case "invalidRecipients":
		return "One of the addresses to send to is not valid."
	case "forbiddenFrom", "forbiddenMailFrom", "forbiddenToSend":
		return "You may not send from that address."
	}
	return ""
}

func input(w http.ResponseWriter, r *http.Request, v any) error {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON)).Decode(v); err != nil {
		return badRequest("The request is not valid, or is too large.")
	}
	return nil
}

func answer(w http.ResponseWriter, v any) error {
	weblogin.WriteJSON(w, http.StatusOK, v)
	return nil
}

// mail runs methods as the person.
func (s *server) mail(r *http.Request, p person, calls ...call) ([]json.RawMessage, error) {
	return s.admin.batch(r.Context(), p.mailbox, mailCapabilities, calls...)
}

// get runs one method as the person and decodes its answer.
func (s *server) get(r *http.Request, p person, method string, args object, out any) error {
	b, err := s.mail(r, p, call{method, args})
	if err != nil {
		return err
	}
	return json.Unmarshal(b[0], out)
}

// changed is the answer to a method that changes something.
type changed struct {
	Created map[string]struct {
		ID string `json:"id"`
	} `json:"created"`
	NotCreated   map[string]*jmapError `json:"notCreated"`
	NotUpdated   map[string]*jmapError `json:"notUpdated"`
	NotDestroyed map[string]*jmapError `json:"notDestroyed"`
}

// set changes something as the person.
func (s *server) set(r *http.Request, p person, method string, args object) (changed, error) {
	var c changed
	if err := s.get(r, p, method, args, &c); err != nil {
		return c, err
	}
	return c, c.err()
}

func (c changed) err() error {
	for _, m := range []map[string]*jmapError{c.NotCreated, c.NotUpdated, c.NotDestroyed} {
		for _, e := range m {
			return e
		}
	}
	return nil
}

// Folder is a folder in a mailbox.
type Folder struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Parent string `json:"parentId"`
	// Role is what the folder is for, such as inbox or trash, or empty for the
	// person's own folders.
	Role   string `json:"role"`
	Order  int    `json:"sortOrder"`
	Total  int    `json:"totalEmails"`
	Unread int    `json:"unreadEmails"`
}

// Box is a mailbox: the person's own, or a group's.
type Box struct {
	Account string `json:"account"`
	Name    string `json:"name"`
	// Address is what it sends from, the first of Addresses.
	Address   string   `json:"address"`
	Addresses []string `json:"addresses"`
	Shared    bool     `json:"shared"`
	Signature string   `json:"signature"`
	Folders   []Folder `json:"folders"`
	// State changes when something in the mailbox does.
	State string `json:"state"`
}

// State is what the page needs to begin with, and asks for again to see
// whether there is anything new. The first mailbox is the person's own.
type State struct {
	Name  string `json:"name"`
	Boxes []Box  `json:"boxes"`
}

type identity struct {
	ID        string `json:"id"`
	Email     string `json:"email"`
	Signature string `json:"textSignature"`
}

// boxes are the person's mailboxes without their contents, the own one first.
func (s *server) boxes(r *http.Request, p person) ([]Box, error) {
	resp, err := s.admin.request(r.Context(), p.mailbox, http.MethodGet, "/jmap/session", "", nil, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the mail server answered %s to %s", resp.Status, p.mailbox)
	}
	var v struct {
		Accounts map[string]struct {
			Name string `json:"name"`
		} `json:"accounts"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&v); err != nil {
		return nil, err
	}
	groups := s.groupsOf(p.uid)
	var out []Box
	for id, a := range v.Accounts {
		if strings.EqualFold(a.Name, p.mailbox) {
			out = append(out, Box{Account: id, Name: p.name, Address: p.addresses[0], Addresses: p.addresses})
		} else if i := slices.IndexFunc(groups, func(g group) bool { return strings.EqualFold(g.mailbox, a.Name) }); i >= 0 {
			out = append(out, Box{Account: id, Name: groups[i].name, Address: groups[i].addresses[0], Addresses: groups[i].addresses, Shared: true})
		}
	}
	slices.SortFunc(out, func(a, b Box) int {
		if a.Shared != b.Shared {
			if b.Shared {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(out) == 0 || out[0].Shared {
		return nil, fmt.Errorf("the mail server has no mailbox for %s", p.mailbox)
	}
	return out, nil
}

func (s *server) state(w http.ResponseWriter, r *http.Request, p person) error {
	boxes, err := s.boxes(r, p)
	if err != nil {
		return err
	}
	const each = 3
	for part := range slices.Chunk(boxes, maxCalls/each) {
		var calls []call
		for _, b := range part {
			calls = append(calls,
				call{"Mailbox/get", object{"accountId": b.Account, "ids": nil, "properties": []string{"name", "parentId", "role", "sortOrder", "totalEmails", "unreadEmails"}}},
				call{"Identity/get", object{"accountId": b.Account, "ids": nil}},
				call{"Email/get", object{"accountId": b.Account, "ids": []string{}, "properties": []string{"id"}}})
		}
		got, err := s.mail(r, p, calls...)
		if err != nil {
			return err
		}
		for i := range part {
			b := &part[i]
			var folders struct {
				State string   `json:"state"`
				List  []Folder `json:"list"`
			}
			var ids struct {
				List []identity `json:"list"`
			}
			var emails struct {
				State string `json:"state"`
			}
			for j, v := range []any{&folders, &ids, &emails} {
				if err := json.Unmarshal(got[each*i+j], v); err != nil {
					return err
				}
			}
			b.Folders, b.State = folders.List, folders.State+" "+emails.State
			for _, id := range ids.List {
				if strings.EqualFold(id.Email, b.Address) {
					b.Signature = id.Signature
				}
			}
		}
	}
	return answer(w, State{Name: p.name, Boxes: boxes})
}

// Address is a name and an email address.
type Address struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	// Title is what the person does, in the address book.
	Title string `json:"title,omitempty"`
}

// addressBook is everyone in the company, the groups, and the others that the
// person has written to lately.
func (s *server) addressBook(w http.ResponseWriter, r *http.Request, p person) error {
	st := s.people.Load()
	out := make([]Address, 0, len(st.people)+len(st.groups))
	known := map[string]bool{}
	add := func(a Address) {
		if k := strings.ToLower(a.Email); a.Email != "" && !known[k] {
			known[k] = true
			out = append(out, a)
		}
	}
	for _, x := range st.people {
		add(Address{x.name, x.addresses[0], x.title})
	}
	for _, g := range st.groups {
		add(Address{g.name, g.addresses[0], "Group"})
	}
	slices.SortFunc(out, func(a, b Address) int { return strings.Compare(a.Name, b.Name) })
	account, sent := r.URL.Query().Get("account"), r.URL.Query().Get("sent")
	if account == "" || sent == "" {
		return answer(w, out)
	}
	got, err := s.mail(r, p,
		call{"Email/query", object{"accountId": account, "filter": object{"inMailbox": sent}, "sort": newestFirst, "limit": 200}},
		call{"Email/get", object{"accountId": account, "#ids": object{"resultOf": "0", "name": "Email/query", "path": "/ids"}, "properties": []string{"to", "cc"}}})
	if err != nil {
		return err
	}
	var emails struct {
		List []struct {
			To, Cc []Address
		} `json:"list"`
	}
	if err := json.Unmarshal(got[1], &emails); err != nil {
		return err
	}
	for _, e := range emails.List {
		for _, a := range slices.Concat(e.To, e.Cc) {
			add(a)
		}
	}
	return answer(w, out)
}

var newestFirst = []object{{"property": "receivedAt", "isAscending": false}}

// Email is an email in the list.
type Email struct {
	ID          string          `json:"id"`
	Folders     map[string]bool `json:"mailboxIds"`
	Keywords    map[string]bool `json:"keywords"`
	From        []Address       `json:"from"`
	To          []Address       `json:"to"`
	Subject     string          `json:"subject"`
	Received    time.Time       `json:"receivedAt"`
	Attachments bool            `json:"hasAttachment"`
	Preview     string          `json:"preview"`
}

var listed = []string{"id", "mailboxIds", "keywords", "from", "to", "subject", "receivedAt", "hasAttachment", "preview"}

// List is a part of a folder, or of what a search found.
type List struct {
	Emails []Email `json:"emails"`
	Total  int     `json:"total"`
}

// list gives the emails in a folder, or those in the mailbox that match a
// search. without are folders that a search leaves out.
func (s *server) list(w http.ResponseWriter, r *http.Request, p person) error {
	q := r.URL.Query()
	var conditions []object
	if f := q.Get("folder"); f != "" {
		conditions = append(conditions, object{"inMailbox": f})
	} else if x := q["without"]; len(x) > 0 {
		conditions = append(conditions, object{"inMailboxOtherThan": x})
	}
	if t := strings.TrimSpace(q.Get("search")); t != "" {
		conditions = append(conditions, object{"text": t})
	}
	switch q.Get("only") {
	case "unread":
		conditions = append(conditions, object{"notKeyword": "$seen"})
	case "flagged":
		conditions = append(conditions, object{"hasKeyword": "$flagged"})
	}
	query := object{"accountId": q.Get("account"), "sort": newestFirst, "limit": pageSize, "calculateTotal": true}
	if len(conditions) > 0 {
		query["filter"] = object{"operator": "AND", "conditions": conditions}
	}
	if after := q.Get("after"); after != "" {
		// After the last one that the page has, wherever it is by now.
		query["anchor"], query["anchorOffset"] = after, 1
	}
	got, err := s.mail(r, p, call{"Email/query", query},
		call{"Email/get", object{"accountId": q.Get("account"), "#ids": object{"resultOf": "0", "name": "Email/query", "path": "/ids"}, "properties": listed}})
	if err != nil {
		return err
	}
	var found struct {
		IDs   []string `json:"ids"`
		Total int      `json:"total"`
	}
	var emails struct {
		List []Email `json:"list"`
	}
	if err := errors.Join(json.Unmarshal(got[0], &found), json.Unmarshal(got[1], &emails)); err != nil {
		return err
	}
	// The mail server does not have to give them in the order they are asked for.
	order := make(map[string]int, len(found.IDs))
	for i, id := range found.IDs {
		order[id] = i
	}
	slices.SortFunc(emails.List, func(a, b Email) int { return order[a.ID] - order[b.ID] })
	if emails.List == nil {
		emails.List = []Email{}
	}
	return answer(w, List{Emails: emails.List, Total: found.Total})
}

// maxChange is how many emails can be changed in one request.
const maxChange = 500

// change marks, moves or deletes emails.
func (s *server) change(w http.ResponseWriter, r *http.Request, p person) error {
	var v struct {
		Account string   `json:"account"`
		IDs     []string `json:"ids"`
		Seen    *bool    `json:"seen"`
		Flagged *bool    `json:"flagged"`
		// Junk teaches the spam filter.
		Junk *bool `json:"junk"`
		// Folder is where to move them.
		Folder string `json:"folder"`
		// Destroy deletes them for good.
		Destroy bool `json:"destroy"`
	}
	if err := input(w, r, &v); err != nil {
		return err
	}
	if len(v.IDs) == 0 || len(v.IDs) > maxChange {
		return badRequest(fmt.Sprintf("Choose between 1 and %d emails.", maxChange))
	}
	args := object{"accountId": v.Account}
	if v.Destroy {
		args["destroy"] = v.IDs
	} else {
		patch := object{}
		mark := func(keyword string, on bool) {
			if on {
				patch["keywords/"+keyword] = true
			} else {
				patch["keywords/"+keyword] = nil
			}
		}
		if v.Seen != nil {
			mark("$seen", *v.Seen)
		}
		if v.Flagged != nil {
			mark("$flagged", *v.Flagged)
		}
		if v.Junk != nil {
			mark("$junk", *v.Junk)
			mark("$notjunk", !*v.Junk)
		}
		if v.Folder != "" {
			patch["mailboxIds"] = object{v.Folder: true}
		}
		if len(patch) == 0 {
			return badRequest("There is nothing to change.")
		}
		update := object{}
		for _, id := range v.IDs {
			update[id] = patch
		}
		args["update"] = update
	}
	c, err := s.set(r, p, "Email/set", args)
	if err != nil {
		// Those that are already gone need nothing more.
		for _, m := range []map[string]*jmapError{c.NotUpdated, c.NotDestroyed} {
			for id, e := range m {
				if e.Type == "notFound" {
					delete(m, id)
				}
			}
		}
		if c.NotUpdated == nil && c.NotDestroyed == nil {
			return err
		}
		if err := c.err(); err != nil {
			return err
		}
	}
	return answer(w, object{})
}

// empty deletes everything in the trash or the junk folder for good.
func (s *server) empty(w http.ResponseWriter, r *http.Request, p person) error {
	var v struct {
		Account string `json:"account"`
		Folder  string `json:"folder"`
	}
	if err := input(w, r, &v); err != nil {
		return err
	}
	f, err := s.folder(r, p, v.Account, v.Folder)
	if err != nil {
		return err
	}
	if f.Role != "trash" && f.Role != "junk" {
		return badRequest("Only the folders for deleted emails and junk can be emptied.")
	}
	for {
		var found struct {
			IDs []string `json:"ids"`
		}
		if err := s.get(r, p, "Email/query", object{"accountId": v.Account, "filter": object{"inMailbox": v.Folder}, "limit": maxChange}, &found); err != nil {
			return err
		}
		if len(found.IDs) == 0 {
			return answer(w, object{})
		}
		if _, err := s.set(r, p, "Email/set", object{"accountId": v.Account, "destroy": found.IDs}); err != nil {
			return err
		}
	}
}

func (s *server) folder(r *http.Request, p person, account, id string) (Folder, error) {
	var got struct {
		List []Folder `json:"list"`
	}
	if err := s.get(r, p, "Mailbox/get", object{"accountId": account, "ids": []string{id}}, &got); err != nil {
		return Folder{}, err
	}
	if len(got.List) != 1 {
		return Folder{}, badRequest("The folder is no longer there.")
	}
	return got.List[0], nil
}

type folderInput struct {
	Account string `json:"account"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Parent  string `json:"parentId"`
}

func (v *folderInput) read(w http.ResponseWriter, r *http.Request) error {
	if err := input(w, r, v); err != nil {
		return err
	}
	if v.Name = oneLine(v.Name); v.Name == "" || len(v.Name) > 200 || strings.Contains(v.Name, "/") {
		return badRequest("Give the folder a name, without / in it.")
	}
	return nil
}

func (s *server) createFolder(w http.ResponseWriter, r *http.Request, p person) error {
	var v folderInput
	if err := v.read(w, r); err != nil {
		return err
	}
	o := object{"name": v.Name, "parentId": nil, "isSubscribed": true}
	if v.Parent != "" {
		o["parentId"] = v.Parent
	}
	c, err := s.set(r, p, "Mailbox/set", object{"accountId": v.Account, "create": object{"new": o}})
	if err != nil {
		return folderError(err)
	}
	return answer(w, object{"id": c.Created["new"].ID})
}

// ownFolder refuses the folders that the mail server and the webmail need.
func (s *server) ownFolder(r *http.Request, p person, account, id string) error {
	f, err := s.folder(r, p, account, id)
	if err == nil && f.Role != "" {
		return badRequest("That folder cannot be renamed or deleted.")
	}
	return err
}

func (s *server) renameFolder(w http.ResponseWriter, r *http.Request, p person) error {
	var v folderInput
	if err := v.read(w, r); err != nil {
		return err
	}
	if err := s.ownFolder(r, p, v.Account, v.ID); err != nil {
		return err
	}
	if _, err := s.set(r, p, "Mailbox/set", object{"accountId": v.Account, "update": object{v.ID: object{"name": v.Name}}}); err != nil {
		return folderError(err)
	}
	return answer(w, object{})
}

func (s *server) deleteFolder(w http.ResponseWriter, r *http.Request, p person) error {
	account, id := r.URL.Query().Get("account"), r.URL.Query().Get("id")
	if err := s.ownFolder(r, p, account, id); err != nil {
		return err
	}
	if _, err := s.set(r, p, "Mailbox/set", object{"accountId": account, "destroy": []string{id}, "onDestroyRemoveEmails": false}); err != nil {
		return err
	}
	return answer(w, object{})
}

func folderError(err error) error {
	var e *jmapError
	if errors.As(err, &e) && (e.Type == "alreadyExists" || slices.Contains(e.Properties, "name")) {
		return badRequest("There is already a folder with that name, or the name cannot be used.")
	}
	return err
}

// controls are characters that must not be in a header.
var controls = regexp.MustCompile(`[\x00-\x1f\x7f\x{2028}\x{2029}]+`)

func oneLine(s string) string { return strings.TrimSpace(controls.ReplaceAllString(s, " ")) }
