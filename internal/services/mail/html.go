package mail

import (
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// An email's HTML is written by anyone in the world. It is shown in a frame
// where nothing can run and nothing is fetched (bodyPolicy). What is here comes
// before that: only the elements and attributes in these lists are left, so
// that the frame does not have to be trusted with, for example, a page that
// goes somewhere else by itself, which the policy cannot stop.

var elements = names(`a abbr address article aside b bdi bdo big blockquote br caption center cite code col colgroup dd del details
	div dl dt em figcaption figure font footer h1 h2 h3 h4 h5 h6 header hr i img ins kbd li main mark nav ol p pre q s samp section
	small span strike strong sub summary sup table tbody td tfoot th thead time tr tt u ul var wbr`)

var attributes = names(`align alt bgcolor border cellpadding cellspacing class color colspan dir face height hspace id lang name nowrap
	rowspan size span start style title type valign vspace width`)

// hidden are the elements whose text is not for reading. The parser gives their
// contents as one piece of text.
var hidden = names(`script style title textarea xmp iframe noembed noframes noscript plaintext`)

// blocks are the elements that start on a new line.
var blocks = names(`address article aside blockquote br caption center dd details div dl dt figcaption figure footer h1 h2 h3 h4 h5 h6
	header hr li main nav ol p pre section summary table tr ul`)

func names(s string) map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields(s) {
		out[n] = true
	}
	return out
}

var (
	// remoteCSS finds what a style would fetch. It is only for telling the
	// reader; the policy is what stops it.
	remoteCSS = regexp.MustCompile(`(?i)url\(\s*['"]?\s*(https?:)?//`)
	inlineImg = regexp.MustCompile(`(?i)^data:image/(png|jpeg|gif|webp);base64,[a-z0-9+/=\s]*$`)
)

// maxCIDs is how many different pictures in the email itself are noted.
const maxCIDs = 200

// cleaned is an email's HTML when it is safe to show.
type cleaned struct {
	html string
	// remote says whether there are pictures to fetch from the internet. That
	// tells the sender that the email has been read.
	remote bool
	// cids are the pictures in the email itself that it shows.
	cids []string
}

// clean makes HTML safe to show. picture gives the address for a picture in the
// email itself, or "". Pictures on the internet are left out unless remote.
func clean(in string, remote bool, picture func(cid string) string) cleaned {
	var out cleaned
	var b strings.Builder
	z := xhtml.NewTokenizer(strings.NewReader(in))
	skip := false // the next text belongs to a hidden element
	css := false  // the next text is a style
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			break
		}
		t := z.Token()
		switch tt {
		case xhtml.TextToken:
			switch {
			case css:
				// Without < it cannot end the element.
				text := strings.ReplaceAll(t.Data, "<", "")
				out.remote = out.remote || remoteCSS.MatchString(text)
				b.WriteString("<style>" + text + "</style>")
			case !skip:
				b.WriteString(html.EscapeString(t.Data))
			}
			skip, css = false, false
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			skip, css = hidden[t.Data] && tt == xhtml.StartTagToken, t.DataAtom == atom.Style && tt == xhtml.StartTagToken
			if t.DataAtom == atom.Body {
				t.Data, t.DataAtom = "div", atom.Div
				b.WriteString("<div")
				out.attrs(&b, t, remote, picture)
				b.WriteByte('>')
			} else if elements[t.Data] {
				b.WriteString("<" + t.Data)
				out.attrs(&b, t, remote, picture)
				b.WriteByte('>')
			}
		case xhtml.EndTagToken:
			skip, css = false, false
			if t.DataAtom == atom.Body {
				b.WriteString("</div>")
			} else if elements[t.Data] {
				b.WriteString("</" + t.Data + ">")
			}
		}
	}
	out.html = b.String()
	return out
}

func (c *cleaned) attrs(b *strings.Builder, t xhtml.Token, remote bool, picture func(string) string) {
	write := func(k, v string) { b.WriteString(" " + k + `="` + html.EscapeString(v) + `"`) }
	for _, a := range t.Attr {
		switch {
		case a.Namespace != "":
		case a.Key == "href" && t.DataAtom == atom.A:
			if u := link(a.Val); strings.HasPrefix(u, "#") {
				write("href", u)
			} else if u != "" {
				write("href", u)
				write("target", "_blank")
				write("rel", "noopener noreferrer")
			}
		case a.Key == "src" && t.DataAtom == atom.Img, a.Key == "background":
			v := address(a.Val)
			low := strings.ToLower(v)
			switch {
			case strings.HasPrefix(low, "cid:"):
				cid := v[len("cid:"):]
				if u, err := url.PathUnescape(cid); err == nil {
					cid = u
				}
				// Nobody writes an email with this many, but someone may send one
				// to keep the webmail busy.
				if !slices.Contains(c.cids, cid) && len(c.cids) < maxCIDs {
					c.cids = append(c.cids, cid)
				}
				if picture != nil {
					if p := picture(cid); p != "" {
						write(a.Key, p)
					}
				}
			case inlineImg.MatchString(v):
				write(a.Key, v)
			case strings.HasPrefix(low, "http://"), strings.HasPrefix(low, "https://"), strings.HasPrefix(low, "//"):
				c.remote = true
				if strings.HasPrefix(low, "//") {
					v = "https:" + v
				}
				if remote {
					write(a.Key, v)
				}
			}
		case attributes[a.Key]:
			if a.Key == "style" {
				c.remote = c.remote || remoteCSS.MatchString(a.Val)
			}
			write(a.Key, a.Val)
		}
	}
}

// address is an address as the browser reads it: without line breaks and tabs
// in it, and control characters and spaces around it.
func address(s string) string {
	s = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	return strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
}

// link is where a link may go, or "". An address to write to opens in the
// webmail.
func link(s string) string {
	s = address(s)
	if strings.HasPrefix(s, "#") {
		return s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host != "" {
			return s
		}
	case "mailto":
		return "/?mailto=" + url.QueryEscape(s[len("mailto:"):])
	case "tel":
		return s
	}
	return ""
}

var webAddress = regexp.MustCompile(`https?://[^\s<>"]+`)

// textToHTML shows plain text, with links and with quoted lines in another colour.
func textToHTML(s string) string {
	var b strings.Builder
	b.WriteString(`<div class="ec-text">`)
	for i, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		quoted := strings.HasPrefix(l, ">")
		if quoted {
			b.WriteString(`<span class="ec-quote">`)
		}
		at := 0
		for _, m := range webAddress.FindAllStringIndex(l, -1) {
			// A full stop or bracket after an address is not part of it.
			u := strings.TrimRight(l[m[0]:m[1]], ".,;:!?'*")
			if strings.HasSuffix(u, ")") && !strings.Contains(u, "(") {
				u = u[:len(u)-1]
			}
			b.WriteString(html.EscapeString(l[at:m[0]]))
			if to := link(u); to != "" {
				b.WriteString(`<a href="` + html.EscapeString(to) + `" target="_blank" rel="noopener noreferrer">` + html.EscapeString(u) + `</a>`)
			} else {
				b.WriteString(html.EscapeString(u))
			}
			at = m[0] + len(u)
		}
		b.WriteString(html.EscapeString(l[at:]))
		if quoted {
			b.WriteString(`</span>`)
		}
	}
	b.WriteString(`</div>`)
	return b.String()
}

// htmlToText is the text of an email in HTML, for quoting it in an answer.
func htmlToText(in string) string {
	var b strings.Builder
	z := xhtml.NewTokenizer(strings.NewReader(in))
	skip, pre := false, false
	last := byte('\n') // the last thing written
	href, linkAt := "", 0
	line := func() {
		if last != '\n' {
			b.WriteByte('\n')
			last = '\n'
		}
	}
	text := func(s string) {
		if pre {
			if s != "" {
				b.WriteString(s)
				last = s[len(s)-1]
			}
			return
		}
		for _, r := range s {
			if unicode.IsSpace(r) {
				if last != ' ' && last != '\n' {
					b.WriteByte(' ')
					last = ' '
				}
				continue
			}
			b.WriteRune(r)
			last = 'x'
		}
	}
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			break
		}
		t := z.Token()
		switch tt {
		case xhtml.TextToken:
			if !skip {
				text(t.Data)
			}
			skip = false
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			skip = hidden[t.Data] && tt == xhtml.StartTagToken
			if t.DataAtom == atom.Br {
				b.WriteByte('\n')
				last = '\n'
			} else if blocks[t.Data] {
				line()
			}
			switch t.DataAtom {
			case atom.Pre:
				pre = true
			case atom.Li:
				text("- ")
			case atom.P:
				b.WriteByte('\n')
			case atom.A:
				href, linkAt = "", b.Len()
				for _, a := range t.Attr {
					if u := address(a.Val); a.Key == "href" && strings.HasPrefix(strings.ToLower(u), "http") && link(u) != "" {
						href = u
					}
				}
			}
		case xhtml.EndTagToken:
			skip = false
			switch {
			case t.DataAtom == atom.Pre:
				pre = false
				line()
			case t.DataAtom == atom.Td, t.DataAtom == atom.Th:
				text(" ")
			case t.DataAtom == atom.A:
				if shown := strings.TrimSpace(b.String()[min(linkAt, b.Len()):]); href != "" && shown != "" && !strings.Contains(shown, "://") {
					text(" <" + href + ">")
				}
				href = ""
			case t.DataAtom != atom.Br && blocks[t.Data]:
				line()
			}
		}
	}
	var out []string
	for _, l := range strings.Split(b.String(), "\n") {
		l = strings.TrimRight(l, " \t\r")
		if l == "" && (len(out) == 0 || out[len(out)-1] == "") {
			continue
		}
		out = append(out, l)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
