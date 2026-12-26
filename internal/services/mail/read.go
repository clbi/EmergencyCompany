package mail

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	// maxBody is how much of an email is shown.
	maxBody = 2 << 20
	// maxQuote is how much of an email is quoted in an answer.
	maxQuote = 200 << 10
	// maxPictures is how much the pictures in an email's text may take together.
	maxPictures = 15 << 20
)

// shownPictures are the pictures that a browser may show. SVG is not one of
// them, since it can contain scripts.
var shownPictures = []string{"image/png", "image/jpeg", "image/gif", "image/webp"}

// part is a part of an email.
type part struct {
	PartID      string `json:"partId"`
	BlobID      string `json:"blobId"`
	Type        string `json:"type"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	Disposition string `json:"disposition"`
	CID         string `json:"cid"`
}

// Attachment is a file in an email. The page gets it at /attachment.
type Attachment struct {
	Blob string `json:"blob"`
	Name string `json:"name"`
	Type string `json:"type"`
	Size int64  `json:"size"`
	// Picture says whether the browser can show it.
	Picture bool `json:"picture"`
}

// Message is an email that has been opened.
type Message struct {
	Email
	Cc         []Address `json:"cc"`
	Bcc        []Address `json:"bcc"`
	ReplyTo    []Address `json:"replyTo"`
	Sent       time.Time `json:"sentAt"`
	MessageID  []string  `json:"messageId"`
	InReplyTo  []string  `json:"inReplyTo"`
	References []string  `json:"references"`
	Blob       string    `json:"blobId"`
	Size       int64     `json:"size"`

	Files []Attachment `json:"files"`
	// Remote says whether there are pictures to fetch from the internet.
	Remote bool `json:"remote"`
	// Text is the email as text, for quoting it.
	Text string `json:"text"`
	// Outside says whether the sender is outside the company, and Pretends
	// whether the sender then has the name of someone in it.
	Outside  bool `json:"outside"`
	Pretends bool `json:"pretends"`
}

// fullEmail is an email as the mail server gives it.
type fullEmail struct {
	Message
	SentAt     *time.Time `json:"sentAt"`
	TextBody   []part     `json:"textBody"`
	HTMLBody   []part     `json:"htmlBody"`
	Parts      []part     `json:"attachments"`
	BodyValues map[string]struct {
		Value string `json:"value"`
	} `json:"bodyValues"`
}

var opened = append(slices.Clone(listed), "cc", "bcc", "replyTo", "sentAt", "messageId", "inReplyTo", "references", "blobId", "size",
	"textBody", "htmlBody", "attachments", "bodyValues")

func (s *server) open(r *http.Request, p person, account, id string) (*fullEmail, error) {
	var got struct {
		List []fullEmail `json:"list"`
	}
	if err := s.get(r, p, "Email/get", object{"accountId": account, "ids": []string{id}, "properties": opened,
		"bodyProperties":      []string{"partId", "blobId", "type", "name", "size", "disposition", "cid"},
		"fetchTextBodyValues": true, "fetchHTMLBodyValues": true, "maxBodyValueBytes": maxBody}, &got); err != nil {
		return nil, err
	}
	if len(got.List) != 1 {
		return nil, errGone
	}
	return &got.List[0], nil
}

// render is the email's text as HTML that is safe to show. picture is as in clean.
func (e *fullEmail) render(remote bool, picture func(string) string) (out cleaned, plain bool) {
	plain = true
	var all strings.Builder
	left := maxBody
	for _, b := range e.HTMLBody {
		v := e.BodyValues[b.PartID].Value
		if left -= len(v); left < 0 {
			all.WriteString("<p><i>The email is too long to be shown in full. Open the original to read the rest.</i></p>")
			break
		}
		switch {
		case b.Type == "text/html":
			plain = false
			c := clean(v, remote, picture)
			all.WriteString(c.html)
			out.remote = out.remote || c.remote
			out.cids = append(out.cids, c.cids...)
		case strings.HasPrefix(b.Type, "text/"):
			all.WriteString(textToHTML(v))
		}
	}
	out.html = all.String()
	return out, plain
}

// files are the email's files, apart from the pictures that are shown in the text.
func (e *fullEmail) files(shown []string) []Attachment {
	out := []Attachment{}
	seen := map[string]bool{}
	for _, a := range slices.Concat(e.Parts, e.HTMLBody) {
		text := a.PartID != "" && slices.ContainsFunc(e.HTMLBody, func(b part) bool { return b.PartID == a.PartID }) && strings.HasPrefix(a.Type, "text/")
		if a.BlobID == "" || seen[a.BlobID] || text || a.CID != "" && slices.Contains(shown, a.CID) {
			continue
		}
		seen[a.BlobID] = true
		out = append(out, Attachment{Blob: a.BlobID, Name: fileName(a.Name, a.Type), Type: a.Type, Size: a.Size, Picture: slices.Contains(shownPictures, a.Type)})
	}
	return out
}

// fileName is a name for a file, also when the email gives none.
func fileName(name, typ string) string {
	name = strings.Map(func(r rune) rune {
		switch {
		case strings.ContainsRune(`/\:*?"<>|`, r):
			return '_'
		// These change the direction of the text, so that a program can look like a document.
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f:
			return -1
		}
		return r
	}, oneLine(name))
	if name = strings.TrimLeft(name, ". "); name != "" {
		return name
	}
	switch typ {
	case "message/rfc822":
		return "email.eml"
	case "text/calendar":
		return "invitation.ics"
	case "text/html":
		return "attachment.html"
	case "application/pdf":
		return "attachment.pdf"
	}
	if slices.Contains(shownPictures, typ) {
		return "picture." + strings.TrimPrefix(typ, "image/")
	}
	return "attachment"
}

func (s *server) message(w http.ResponseWriter, r *http.Request, p person) error {
	q := r.URL.Query()
	e, err := s.open(r, p, q.Get("account"), q.Get("id"))
	if err != nil {
		return err
	}
	m := e.Message
	if e.SentAt != nil {
		m.Sent = *e.SentAt
	} else {
		m.Sent = m.Received
	}
	shown, _ := e.render(false, nil)
	m.Remote, m.Files = shown.remote, e.files(shown.cids)
	for _, b := range e.TextBody {
		v := e.BodyValues[b.PartID].Value
		if b.Type == "text/html" {
			v = htmlToText(v)
		} else if !strings.HasPrefix(b.Type, "text/") {
			continue
		}
		m.Text += strings.ReplaceAll(v, "\r\n", "\n")
		if len(m.Text) > maxQuote {
			break
		}
	}
	if len(m.Text) > maxQuote {
		m.Text = strings.ToValidUTF8(m.Text[:maxQuote], "") + "\n[…]"
	}
	m.Outside, m.Pretends = s.sender(m.From)
	return answer(w, m)
}

// sender says whether the sender is outside the company, and in that case
// whether the name is somebody's in it. That is how fraudsters write.
func (s *server) sender(from []Address) (outside, pretends bool) {
	st := s.people.Load()
	for _, a := range from {
		_, domain, _ := strings.Cut(a.Email, "@")
		if strings.EqualFold(domain, s.cfg.Domain) {
			continue
		}
		outside = true
		name := strings.Join(strings.Fields(strings.ToLower(a.Name)), " ")
		if strings.Contains(name, "@"+strings.ToLower(s.cfg.Domain)) {
			pretends = true
		}
		for _, p := range st.people {
			pretends = pretends || name != "" && name == strings.ToLower(p.name)
		}
	}
	return outside, pretends
}

// bodyPolicy is what the frame with an email may do: show text and the
// pictures in the email, and open links in a new tab. It is a site of its own to the
// browser, so it cannot reach the webmail.
func bodyPolicy(remote bool) string {
	img := "data:"
	if remote {
		img += " http: https:"
	}
	return "default-src 'none'; style-src 'unsafe-inline'; img-src " + img +
		"; base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox allow-popups allow-popups-to-escape-sandbox"
}

const bodyStyle = `body{margin:0;padding:1rem;font:16px/1.5 system-ui,sans-serif;overflow-wrap:anywhere}img{max-width:100%}` +
	`.ec-text{white-space:pre-wrap}.ec-quote{color:color-mix(in srgb,CanvasText 60%,Canvas)}`

// body is the email's text, as a page of its own in a frame.
func (s *server) body(w http.ResponseWriter, r *http.Request, p person) error {
	q := r.URL.Query()
	account, remote := q.Get("account"), q.Has("pictures")
	e, err := s.open(r, p, account, q.Get("id"))
	if err != nil {
		return err
	}
	parts := map[string]part{}
	for _, a := range slices.Concat(e.Parts, e.HTMLBody) {
		if a.CID != "" {
			parts[a.CID] = a
		}
	}
	// A picture that is shown many times is in the page as many times.
	left := maxPictures
	got := map[string]string{}
	out, plain := e.render(remote, func(cid string) string {
		if u, ok := got[cid]; ok {
			if left -= len(u); left < 0 {
				return ""
			}
			return u
		}
		got[cid] = ""
		a, ok := parts[cid]
		if !ok || a.Size > int64(left) {
			return ""
		}
		b, err := s.picture(r, p, account, a.BlobID, left)
		if err != nil {
			s.log.Warn("a picture in an email could not be shown", "user", p.uid, "error", err)
			return ""
		}
		left -= len(b)
		if typ := http.DetectContentType(b); slices.Contains(shownPictures, typ) {
			got[cid] = "data:" + typ + ";base64," + base64.StdEncoding.EncodeToString(b)
		}
		return got[cid]
	})
	// Emails in HTML are made for a white page.
	scheme := "light"
	if plain {
		scheme = "light dark"
	}
	h := w.Header()
	h.Set("Content-Security-Policy", bodyPolicy(remote))
	h.Set("Content-Type", "text/html; charset=utf-8")
	_, err = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="%s"><meta name="referrer" content="no-referrer"><title>Email</title><style>%s</style></head><body>%s</body></html>`,
		scheme, bodyStyle, out.html)
	if err != nil {
		s.log.Debug("the reader went away", "error", err)
	}
	return nil
}

func (s *server) picture(r *http.Request, p person, account, blob string, most int) ([]byte, error) {
	resp, err := s.download(r, p, account, blob)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(most)+1))
	if err == nil && len(b) > most {
		err = errors.New("the pictures are too large")
	}
	return b, err
}

var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

// download gets a file from the mail server, which checks that the person may
// have it. The caller closes the body.
func (s *server) download(r *http.Request, p person, account, blob string) (*http.Response, error) {
	if !identifier.MatchString(account) || !identifier.MatchString(blob) {
		return nil, errGone
	}
	resp, err := s.admin.request(r.Context(), p.mailbox, http.MethodGet, "/jmap/download/"+account+"/"+blob+"/file?accept="+url.QueryEscape("application/octet-stream"), "", nil, 0)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp, nil
	case http.StatusNotFound, http.StatusForbidden:
		err = errGone
	default:
		err = fmt.Errorf("the mail server answered %s to a download", resp.Status)
	}
	_ = resp.Body.Close()
	return nil, err
}

// attachment sends a file in an email. Only pictures are shown by the browser;
// the rest is downloaded, whatever the email says that it is.
func (s *server) attachment(w http.ResponseWriter, r *http.Request, p person) error {
	q := r.URL.Query()
	resp, err := s.download(r, p, q.Get("account"), q.Get("blob"))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	in := bufio.NewReader(resp.Body)
	how, typ := "attachment", "application/octet-stream"
	if q.Has("show") {
		start, _ := in.Peek(512)
		if t := http.DetectContentType(start); slices.Contains(shownPictures, t) {
			how, typ = "inline", t
		}
	}
	h := w.Header()
	h.Set("Content-Type", typ)
	h.Set("Content-Disposition", mime.FormatMediaType(how, map[string]string{"filename": fileName(q.Get("name"), "")}))
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	if resp.ContentLength >= 0 {
		h.Set("Content-Length", fmt.Sprint(resp.ContentLength))
	}
	if _, err := io.Copy(w, in); err != nil {
		s.log.Debug("a download was interrupted", "error", err)
	}
	return nil
}
