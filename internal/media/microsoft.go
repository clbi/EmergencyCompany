package media

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Sources for which the host itself finds the download link at Microsoft,
// instead of a link or path from the technician.
const (
	// SourceWindows11Eval is Windows 11 Enterprise Evaluation from
	// Microsoft's Evaluation Center: English (United Kingdom), 64-bit.
	// It works for 90 days and needs no product key.
	SourceWindows11Eval = "microsoft:windows11-enterprise-eval"
	// SourceWindows11 is ordinary English Windows 11 (Home/Pro/Education), 64-bit,
	// from Microsoft's download page. The computers need a licence.
	SourceWindows11 = "microsoft:windows11"
)

// EvalCenterPage is the page with the links to Windows 11 Enterprise Evaluation.
const EvalCenterPage = "https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise"

// evalFallback is the link to English (GB) Enterprise Evaluation when
// the page cannot be read. Microsoft changes the link with new versions, so the page
// is read first.
const evalFallback = "https://go.microsoft.com/fwlink/?LinkId=2382700&clcid=0x409&culture=en-us&country=us"

// IsMicrosoftSource says whether src is a source that the host itself looks up at
// Microsoft.
func IsMicrosoftSource(src string) bool {
	return src == SourceWindows11Eval || src == SourceWindows11
}

var (
	anchorTag = regexp.MustCompile(`(?is)<a\b[^>]*>`)
	attr      = regexp.MustCompile(`(?is)\b(aria-label|href)\s*=\s*"([^"]*)"`)
)

// resolve gives the download link for a Microsoft source.
func (s *Store) resolve(ctx context.Context, src string) (string, error) {
	switch src {
	case SourceWindows11Eval:
		u, err := s.evalLink(ctx, s.EvalPage)
		if err != nil {
			s.log().Warn("the Evaluation Center could not be read, using a known link", "error", err)
			return evalFallback, nil
		}
		return u, nil
	case SourceWindows11:
		return s.Microsoft.Windows11Link(ctx, s.Client, Windows11Language)
	}
	return "", fmt.Errorf("unknown source %q", src)
}

// evalLink reads the Evaluation Center and picks out the link to Windows 11
// Enterprise (not LTSC), 64-bit, English (GB).
func (s *Store) evalLink(ctx context.Context, page string) (string, error) {
	if page == "" {
		page = EvalCenterPage
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: time.Minute}
	if s.Client != nil {
		client.Transport = s.Client.Transport
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New(resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	return EvalLinkFromPage(string(b))
}

// EvalLinkFromPage finds the link to English (GB) Windows 11 Enterprise
// Evaluation, 64-bit, in the Evaluation Center's HTML.
func EvalLinkFromPage(page string) (string, error) {
	for _, tag := range anchorTag.FindAllString(page, -1) {
		var label, href string
		for _, m := range attr.FindAllStringSubmatch(tag, -1) {
			switch strings.ToLower(m[1]) {
			case "aria-label":
				label = html.UnescapeString(m[2])
			case "href":
				href = html.UnescapeString(m[2])
			}
		}
		if !strings.Contains(label, "Windows 11 Enterprise ISO 64-bit (en-GB)") {
			continue
		}
		u, err := url.Parse(href)
		if err != nil || u.Scheme != "https" || (u.Host != "go.microsoft.com" && !strings.HasSuffix(u.Host, ".microsoft.com")) {
			return "", fmt.Errorf("unexpected link %q", href)
		}
		return href, nil
	}
	return "", errors.New("finds no link to Windows 11 Enterprise (en-GB)")
}
