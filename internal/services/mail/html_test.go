package mail

import (
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`<p onclick="x()">Hi <b>Anna</b> &amp; Bo</p>`, `<p>Hi <b>Anna</b> &amp; Bo</p>`},
		{`<script>alert("<p>1</p>")</script>after`, `after`},
		{`<SCRIPT SRC=x></SCRIPT ><title>x</title>after`, `after`},
		{`<meta http-equiv="refresh" content="0;url=https://evil.example"><base href="https://evil.example"><link rel="stylesheet" href="x">after`, `after`},
		{`<iframe src="https://evil.example"><p>in</p></iframe><object data="x"></object><embed src="x">after`, `after`},
		{`<form action="https://evil.example"><input name="p"><button formaction="x">Go</button></form>`, `Go`},
		{`<svg onload="x()"><style><img src=x onerror=x()></style><a xlink:href="javascript:x()">t</a></svg>`, `<style>img src=x onerror=x()></style><a>t</a>`},
		{`<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=x()&gt;">`, `<table><style>!--</style><img title="--&gt;&lt;img src=1 onerror=x()&gt;">`},
		{`<a href="https://example.org/?a=1&amp;b=2" target="_top" ping="https://evil.example">x</a>`, `<a href="https://example.org/?a=1&amp;b=2" target="_blank" rel="noopener noreferrer">x</a>`},
		{"<a href=\" java\nscript:x()\">x</a><a href=\"data:text/html,x\">y</a><a href=\"/logout\">z</a><a href=\"vbscript:x\">w</a>", `<a>x</a><a>y</a><a>z</a><a>w</a>`},
		{`<a href="mailto:bo@example.org?subject=Hi">x</a><a href="#part">y</a>`, `<a href="/?mailto=bo%40example.org%3Fsubject%3DHi" target="_blank" rel="noopener noreferrer">x</a><a href="#part">y</a>`},
		{`<img src="data:image/svg+xml;base64,PHN2Zz4="><img src="data:image/png;base64,iVBORw0="><img src="file:///etc/passwd" srcset="https://evil.example 2x">`, `<img><img src="data:image/png;base64,iVBORw0="><img>`},
		{`<!--[if mso]><p>x</p><![endif]--><![if !mso]><p>y</p><![endif]>`, `<p>y</p>`},
		{`<html><head><style>p{color:red}</style></head><body bgcolor="#eee" onload="x()"><p>x</p></body></html>`, `<style>p{color:red}</style><div bgcolor="#eee"><p>x</p></div>`},
		{`<p title='"><script>x()</script>'>x</p>`, `<p title="&#34;&gt;&lt;script&gt;x()&lt;/script&gt;">x</p>`},
	} {
		if got := clean(c.in, true, nil); got.html != c.want {
			t.Errorf("%s\ngives %s\nwant  %s", c.in, got.html, c.want)
		}
	}
}

func TestCleanPictures(t *testing.T) {
	for in, want := range map[string]string{
		`<img src="https://x.example/a.gif" alt="A">`:   `<img src="https://x.example/a.gif" alt="A">`,
		`<img src="//x.example/a.gif">`:                 `<img src="https://x.example/a.gif">`,
		`<td background="http://x.example/a.gif">`:      `<td background="http://x.example/a.gif">`,
		`<p style="background:URL( 'http://x/a.gif')">`: `<p style="background:URL( &#39;http://x/a.gif&#39;)">`,
	} {
		if got := clean(in, true, nil); got.html != want || !got.remote {
			t.Errorf("%s gives %+v", in, got)
		}
		if got := clean(in, false, nil); !got.remote || strings.Contains(got.html, "src=") || strings.Contains(got.html, "background=") {
			t.Errorf("%s without pictures gives %+v", in, got)
		}
	}
	got := clean(`<img src="cid:logo%40x"><img src="CID:logo@x"><img src="cid:other">`, false, func(cid string) string {
		if cid == "logo@x" {
			return "data:image/png;base64,AA=="
		}
		return ""
	})
	if got.html != `<img src="data:image/png;base64,AA=="><img src="data:image/png;base64,AA=="><img>` || got.remote || len(got.cids) != 2 {
		t.Errorf("%+v", got)
	}
}

func TestTextToHTML(t *testing.T) {
	got := textToHTML("Hi <b>\r\nsee (https://example.org/a?b=1&c=2).\n> old javascript:x()")
	want := `<div class="ec-text">Hi &lt;b&gt;` + "\n" + `see (<a href="https://example.org/a?b=1&amp;c=2" target="_blank" rel="noopener noreferrer">https://example.org/a?b=1&amp;c=2</a>).` +
		"\n" + `<span class="ec-quote">&gt; old javascript:x()</span></div>`
	if got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
}

func TestHTMLToText(t *testing.T) {
	got := htmlToText(`<head><title>T</title><style>p{}</style></head><h1>News</h1><p>Hi  <b>Anna</b>,<br>see <a href="https://example.org">the page</a> or <a href="https://a.example">https://a.example</a></p>
		<ul><li>One</li><li>Two</li></ul><table><tr><td>a</td><td>b</td></tr></table><pre>x  y
z</pre><script>no()</script>`)
	want := "News\n\nHi Anna,\nsee the page <https://example.org> or https://a.example\n- One\n- Two\na b\nx  y\nz"
	if got != want {
		t.Errorf("%q\nwant %q", got, want)
	}
}
