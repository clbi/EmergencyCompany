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

// Källor som värden själv hittar nedladdningslänken till hos Microsoft, i
// stället för en länk eller sökväg från teknikern.
const (
	// SourceWindows11Eval är Windows 11 Enterprise Evaluation från
	// Microsofts Evaluation Center: engelska (Storbritannien), 64 bitar.
	// Den fungerar i 90 dagar och behöver ingen produktnyckel.
	SourceWindows11Eval = "microsoft:windows11-enterprise-eval"
	// SourceWindows11 är vanlig engelsk Windows 11 (Home/Pro/Education), 64
	// bitar, från Microsofts nedladdningssida. Datorerna behöver licens.
	SourceWindows11 = "microsoft:windows11"
)

// EvalCenterPage är sidan med länkarna till Windows 11 Enterprise Evaluation.
const EvalCenterPage = "https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise"

// evalFallback är länken till engelsk (GB) Enterprise Evaluation när
// sidan inte kan läsas. Microsoft byter länk vid nya versioner, så sidan
// läses först.
const evalFallback = "https://go.microsoft.com/fwlink/?LinkId=2382700&clcid=0x409&culture=en-us&country=us"

// IsMicrosoftSource säger om src är en källa som värden själv slår upp hos
// Microsoft.
func IsMicrosoftSource(src string) bool {
	return src == SourceWindows11Eval || src == SourceWindows11
}

var (
	anchorTag = regexp.MustCompile(`(?is)<a\b[^>]*>`)
	attr      = regexp.MustCompile(`(?is)\b(aria-label|href)\s*=\s*"([^"]*)"`)
)

// resolve ger nedladdningslänken för en Microsoft-källa.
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

// evalLink läser Evaluation Center och plockar ut länken till Windows 11
// Enterprise (inte LTSC), 64 bitar, engelska (GB).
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

// EvalLinkFromPage hittar länken till engelsk (GB) Windows 11 Enterprise
// Evaluation, 64 bitar, i Evaluation Centers HTML.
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
