package mail

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	netmail "net/mail"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"

	"github.com/clbi/emergencycompany/internal/weblogin"
)

const (
	// maxFiles is how much the files in an email may take together. Many mail
	// servers refuse emails that are larger.
	maxFiles = 25 << 20
	// maxRecipients is how many an email can be sent to.
	maxRecipients = 200
	maxSignature  = 4000
)

// Draft is an email being written.
type Draft struct {
	// Account is the mailbox to send from, the person's own or a group's.
	Account string `json:"account"`
	// ID is the draft as it was saved the last time, or empty.
	ID string `json:"id"`
	// To, Cc and Bcc are addresses with commas between them.
	To         string       `json:"to"`
	Cc         string       `json:"cc"`
	Bcc        string       `json:"bcc"`
	Subject    string       `json:"subject"`
	Text       string       `json:"text"`
	Files      []Attachment `json:"files"`
	InReplyTo  []string     `json:"inReplyTo"`
	References []string     `json:"references"`
}

// Saved is where a draft is. The files are the same as those in the draft, in
// the same order, but from now on they are found in the saved draft.
type Saved struct {
	ID    string       `json:"id"`
	Files []Attachment `json:"files"`
}

// parseAddresses reads addresses with commas or semicolons between them.
func parseAddresses(s string) ([]Address, error) {
	s = strings.Trim(oneLine(s), ",; ")
	if s == "" {
		return []Address{}, nil
	}
	list, err := netmail.ParseAddressList(s)
	if err != nil {
		list, err = netmail.ParseAddressList(strings.ReplaceAll(s, ";", ","))
	}
	if err != nil {
		return nil, badRequest(fmt.Sprintf("Check the addresses: %q cannot be read as email addresses with commas between them.", s))
	}
	out := make([]Address, 0, len(list))
	for _, a := range list {
		at := strings.LastIndexByte(a.Address, '@')
		domain, err := idna.Lookup.ToASCII(a.Address[at+1:])
		if err != nil || !strings.Contains(domain, ".") {
			return nil, badRequest(fmt.Sprintf("Check the address %s: the part after @ is not a domain.", a.Address))
		}
		out = append(out, Address{Name: oneLine(a.Name), Email: a.Address[:at+1] + domain})
	}
	return out, nil
}

// messageIDs keeps those that can be in a header.
func messageIDs(in []string) []string {
	out := slices.DeleteFunc(slices.Clone(in), func(s string) bool {
		return s == "" || len(s) > 500 || strings.ContainsAny(s, "<> \t\r\n") || controls.MatchString(s)
	})
	// The first one and the latest are what mail programs look at.
	if len(out) > 20 {
		out = append(out[:1], out[len(out)-19:]...)
	}
	return out
}

// headerAddresses are addresses as the mail server wants them.
func headerAddresses(as []Address) []object {
	out := make([]object, len(as))
	for i, a := range as {
		out[i] = object{"name": nil, "email": a.Email}
		if a.Name != "" {
			out[i]["name"] = a.Name
		}
	}
	return out
}

var mimeType = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$`)

func contentType(s string) string {
	s = strings.ToLower(s)
	// A part of these types would be read as a part of the email itself.
	if !mimeType.MatchString(s) || strings.HasPrefix(s, "multipart/") || strings.HasPrefix(s, "message/") && s != "message/rfc822" {
		return "application/octet-stream"
	}
	return s
}

// box is one of the person's mailboxes, with the folders for drafts and sent emails.
func (s *server) box(r *http.Request, p person, account string) (b Box, drafts, sent string, err error) {
	boxes, err := s.boxes(r, p)
	if err != nil {
		return b, "", "", err
	}
	i := slices.IndexFunc(boxes, func(b Box) bool { return b.Account == account })
	if i < 0 {
		return b, "", "", badRequest("You may not send from that mailbox.")
	}
	var got struct {
		List []Folder `json:"list"`
	}
	if err := s.get(r, p, "Mailbox/get", object{"accountId": account, "ids": nil}, &got); err != nil {
		return b, "", "", err
	}
	for _, f := range got.List {
		switch f.Role {
		case "drafts":
			drafts = f.ID
		case "sent":
			sent = f.ID
		}
	}
	if drafts == "" || sent == "" {
		return b, "", "", errors.New("the mailbox has no folder for drafts or sent emails")
	}
	return boxes[i], drafts, sent, nil
}

// saveDraft saves the email in the folder for drafts, in place of the earlier
// version of it.
func (s *server) saveDraft(w http.ResponseWriter, r *http.Request, p person) error {
	var d Draft
	if err := input(w, r, &d); err != nil {
		return err
	}
	to, err := parseAddresses(d.To)
	if err != nil {
		return err
	}
	cc, err := parseAddresses(d.Cc)
	if err != nil {
		return err
	}
	bcc, err := parseAddresses(d.Bcc)
	if err != nil {
		return err
	}
	var size int64
	files := make([]object, len(d.Files))
	for i, f := range d.Files {
		size += f.Size
		files[i] = object{"blobId": f.Blob, "type": contentType(f.Type), "name": fileName(f.Name, f.Type), "disposition": "attachment"}
	}
	if size > maxFiles {
		return badRequest("The files are too large together. An email can have 25 MB of files; put larger ones on the file server.")
	}
	box, drafts, _, err := s.box(r, p, d.Account)
	if err != nil {
		return err
	}
	email := object{"mailboxIds": object{drafts: true}, "keywords": object{"$draft": true, "$seen": true},
		"from": headerAddresses([]Address{{Name: box.Name, Email: box.Address}}), "to": headerAddresses(to), "cc": headerAddresses(cc), "bcc": headerAddresses(bcc),
		"subject": oneLine(d.Subject), "sentAt": time.Now().Format(time.RFC3339),
		"textBody": []object{{"partId": "text", "type": "text/plain"}}, "bodyValues": object{"text": object{"value": strings.ReplaceAll(d.Text, "\r\n", "\n")}}}
	for k, v := range map[string][]string{"inReplyTo": messageIDs(d.InReplyTo), "references": messageIDs(d.References)} {
		if len(v) > 0 {
			email[k] = v
		}
	}
	for _, k := range []string{"to", "cc", "bcc"} {
		if len(email[k].([]object)) == 0 {
			delete(email, k)
		}
	}
	if len(files) > 0 {
		email["attachments"] = files
	}
	c, err := s.set(r, p, "Email/set", object{"accountId": d.Account, "create": object{"draft": email}})
	if err != nil {
		return err
	}
	saved := Saved{ID: c.Created["draft"].ID, Files: d.Files}
	if len(files) > 0 {
		// The files are now in the draft, and the uploaded ones will be removed.
		var got struct {
			List []struct {
				Attachments []part `json:"attachments"`
			} `json:"list"`
		}
		if err := s.get(r, p, "Email/get", object{"accountId": d.Account, "ids": []string{saved.ID}, "properties": []string{"attachments"},
			"bodyProperties": []string{"blobId", "size"}}, &got); err != nil {
			return err
		}
		if len(got.List) != 1 || len(got.List[0].Attachments) != len(files) {
			return errors.New("the files are not in the draft")
		}
		for i, a := range got.List[0].Attachments {
			saved.Files[i].Blob, saved.Files[i].Size = a.BlobID, a.Size
		}
	}
	// The earlier version goes last, so that there always is one.
	if d.ID != "" {
		if err := s.dropDraft(r, p, d.Account, d.ID); err != nil {
			s.log.Warn("an earlier version of a draft was not removed", "user", p.uid, "error", err)
		}
	}
	return answer(w, saved)
}

// stored is a saved draft.
type stored struct {
	Keywords    map[string]bool `json:"keywords"`
	From        []Address       `json:"from"`
	To, Cc, Bcc []Address
}

// draft is the saved draft with that ID, or errGone if it has been sent.
func (s *server) draft(r *http.Request, p person, account, id string) (stored, error) {
	var got struct {
		List []stored `json:"list"`
	}
	err := s.get(r, p, "Email/get", object{"accountId": account, "ids": []string{id}, "properties": []string{"keywords", "from", "to", "cc", "bcc"}}, &got)
	if err == nil && (len(got.List) != 1 || !got.List[0].Keywords["$draft"]) {
		err = errGone
	}
	if err != nil {
		return stored{}, err
	}
	return got.List[0], nil
}

// dropDraft removes a draft. An email that has been sent is left alone.
func (s *server) dropDraft(r *http.Request, p person, account, id string) error {
	if _, err := s.draft(r, p, account, id); err != nil {
		if errors.Is(err, errGone) {
			return nil
		}
		return err
	}
	_, err := s.set(r, p, "Email/set", object{"accountId": account, "destroy": []string{id}})
	return err
}

// sending gives the person's lock for sending.
func (s *server) sending(uid string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.busy[uid]
	if l == nil {
		l = &sync.Mutex{}
		s.busy[uid] = l
	}
	return l
}

// send sends a saved draft. When it is sent it is no longer a draft, so asking
// twice does not send it twice.
func (s *server) send(w http.ResponseWriter, r *http.Request, p person) error {
	var v struct {
		Account string `json:"account"`
		ID      string `json:"id"`
		// Answers is the email that this one answers or forwards, which gets a
		// mark for it.
		Answers *struct {
			Account string `json:"account"`
			ID      string `json:"id"`
			Forward bool   `json:"forward"`
		} `json:"answers"`
	}
	if err := input(w, r, &v); err != nil {
		return err
	}
	l := s.sending(p.uid)
	l.Lock()
	defer l.Unlock()
	box, drafts, sent, err := s.box(r, p, v.Account)
	if err != nil {
		return err
	}
	d, err := s.draft(r, p, v.Account, v.ID)
	if errors.Is(err, errGone) {
		return badRequest("The draft is no longer there. It may have been sent already; look among the sent emails.")
	}
	if err != nil {
		return err
	}
	// The draft may have been made by another mail program.
	if len(d.From) != 1 || !strings.EqualFold(d.From[0].Email, box.Address) {
		return badRequest("The draft has another sender than the mailbox. Save it here first.")
	}
	n := len(d.To) + len(d.Cc) + len(d.Bcc)
	if n == 0 {
		return badRequest("Write who the email is to.")
	}
	if n > maxRecipients {
		return badRequest(fmt.Sprintf("An email can be sent to %d addresses at a time.", maxRecipients))
	}
	id, err := s.identity(r, p, box)
	if err != nil {
		return err
	}
	got, err := s.mail(r, p, call{"EmailSubmission/set", object{"accountId": v.Account, "create": object{"send": object{"emailId": v.ID, "identityId": id.ID}},
		"onSuccessUpdateEmail": object{"#send": object{"mailboxIds/" + drafts: nil, "mailboxIds/" + sent: true, "keywords/$draft": nil}}}})
	if err != nil {
		return err
	}
	var c changed
	if err := json.Unmarshal(got[0], &c); err != nil {
		return err
	}
	if err := c.err(); err != nil {
		return err
	}
	s.log.Info("email sent", "user", p.uid, "from", box.Address, "recipients", n)
	if a := v.Answers; a != nil {
		mark := "$answered"
		if a.Forward {
			mark = "$forwarded"
		}
		if _, err := s.set(r, p, "Email/set", object{"accountId": a.Account, "update": object{a.ID: object{"keywords/" + mark: true}}}); err != nil {
			s.log.Info("the answered email was not marked", "user", p.uid, "error", err)
		}
	}
	return answer(w, object{})
}

// identity is what the mail server calls the right to send from the mailbox's
// address. It makes them itself the first time, but an address that was added
// later has none.
func (s *server) identity(r *http.Request, p person, b Box) (identity, error) {
	var got struct {
		List []identity `json:"list"`
	}
	if err := s.get(r, p, "Identity/get", object{"accountId": b.Account, "ids": nil}, &got); err != nil {
		return identity{}, err
	}
	for _, id := range got.List {
		if strings.EqualFold(id.Email, b.Address) {
			return id, nil
		}
	}
	c, err := s.set(r, p, "Identity/set", object{"accountId": b.Account, "create": object{"new": object{"name": b.Name, "email": b.Address}}})
	return identity{ID: c.Created["new"].ID, Email: b.Address}, err
}

// signature changes what is put below new emails from a mailbox.
func (s *server) signature(w http.ResponseWriter, r *http.Request, p person) error {
	var v struct {
		Account string `json:"account"`
		Text    string `json:"text"`
	}
	if err := input(w, r, &v); err != nil {
		return err
	}
	if len(v.Text) > maxSignature {
		return badRequest("The signature is too long.")
	}
	box, _, _, err := s.box(r, p, v.Account)
	if err != nil {
		return err
	}
	id, err := s.identity(r, p, box)
	if err != nil {
		return err
	}
	if _, err := s.set(r, p, "Identity/set", object{"accountId": v.Account, "update": object{id.ID: object{"textSignature": strings.TrimSpace(v.Text)}}}); err != nil {
		return err
	}
	return answer(w, object{})
}

// upload receives a file for an email. The mail server keeps it for a while.
func (s *server) upload(w http.ResponseWriter, r *http.Request, p person) error {
	q := r.URL.Query()
	account := q.Get("account")
	if !identifier.MatchString(account) {
		return badRequest("The mailbox is missing.")
	}
	if r.ContentLength < 0 {
		return badRequest("The request does not say how large the file is.")
	}
	if r.ContentLength > maxFiles {
		w.Header().Set("Connection", "close")
		return badRequest("The file is larger than 25 MB. Put it on the file server instead.")
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Minute))
	resp, err := s.admin.request(r.Context(), p.mailbox, http.MethodPost, "/jmap/upload/"+account+"/", "application/octet-stream", r.Body, r.ContentLength)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		s.log.Warn("the mail server refused a file", "user", p.uid, "status", resp.Status, "answer", string(b))
		return badRequest("The mail server did not take the file. If you have added many files, wait an hour and try again.")
	}
	var got struct {
		BlobID string `json:"blobId"`
		Size   int64  `json:"size"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		return err
	}
	typ := contentType(q.Get("type"))
	weblogin.WriteJSON(w, http.StatusCreated, Attachment{Blob: got.BlobID, Name: fileName(q.Get("name"), typ), Type: typ, Size: got.Size, Picture: slices.Contains(shownPictures, typ)})
	return nil
}
