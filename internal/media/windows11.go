package media

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Microsoft fetches a download link to ordinary Windows 11 the same way
// as Microsoft's download page (and the script Fido,
// github.com/pbatard/Fido): the session is first approved at vlscppe and ov-df,
// then software-download-connector gives the language versions and the link.
// The link is valid for a day. Microsoft sometimes changes the flow; then this stops
// working and the technician has to paste a link themselves.
//
// The fields are addresses and are replaced in tests; empty means Microsoft's.
type Microsoft struct {
	Page      string // the download page with the editions
	Tags      string // vlscppe.microsoft.com/tags
	OvDf      string // ov-df.microsoft.com
	Connector string // www.microsoft.com/software-download-connector/api
}

// Values that Microsoft's download page uses (the same as Fido).
// Windows11Language is the language for SourceWindows11: English (en-GB),
// the same as Evaluation. Keyboard and formats are still Swedish.
const Windows11Language = "English International"

const (
	msOrgID      = "y6jn8c31"
	msProfileID  = "606624d44113"
	msInstanceID = "560dc9f3-1aa5-4a2f-b63c-9e18f8d0e175"
	msReferer    = "https://www.microsoft.com/software-download/windows11"
	// msEditionFallback is the edition "Windows 11 (multi-edition ISO for x64
	// devices)" in 26H2, if the page cannot be read.
	msEditionFallback = 3813
)

func (m Microsoft) urls() Microsoft {
	def := func(v, d string) string {
		if v == "" {
			return d
		}
		return strings.TrimRight(v, "/")
	}
	return Microsoft{
		Page:      def(m.Page, "https://www.microsoft.com/en-us/software-download/windows11"),
		Tags:      def(m.Tags, "https://vlscppe.microsoft.com/tags"),
		OvDf:      def(m.OvDf, "https://ov-df.microsoft.com"),
		Connector: def(m.Connector, "https://www.microsoft.com/software-download-connector/api"),
	}
}

var (
	editionOption = regexp.MustCompile(`(?i)<option[^>]*value="(\d+)"[^>]*>\s*Windows 11 \(multi-edition ISO for x64`)
	ovdfW         = regexp.MustCompile(`[?&]w=([A-F0-9]+)`)
	ovdfRticks    = regexp.MustCompile(`rticks="\+?(\d+)`)
)

type msError struct {
	Type  int    `json:"Type"`
	Value string `json:"Value"`
}

func msErr(errs []msError) error {
	if len(errs) == 0 {
		return nil
	}
	if errs[0].Type == 9 {
		return errors.New("the download was blocked by Microsoft (code 715-123130); try later or paste a link from microsoft.com/software-download/windows11")
	}
	return errors.New(errs[0].Value)
}

// Windows11Link gives a download link to Windows 11, 64-bit, in
// the language language with Microsoft's English name, for example
// Windows11Language.
func (m Microsoft) Windows11Link(ctx context.Context, client *http.Client, language string) (string, error) {
	u := m.urls()
	if client == nil {
		client = http.DefaultClient
	}
	c := &http.Client{Transport: client.Transport, Timeout: time.Minute, Jar: client.Jar}
	get := func(rawURL string, referer bool) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		if referer {
			req.Header.Set("Referer", msReferer)
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("%s: %s", req.URL.Host, resp.Status)
		}
		return b, nil
	}

	edition := msEditionFallback
	if b, err := get(u.Page, false); err == nil {
		if mm := editionOption.FindSubmatch(b); mm != nil {
			edition, _ = strconv.Atoi(string(mm[1]))
		}
	}

	session, err := newSessionID()
	if err != nil {
		return "", err
	}
	q := url.Values{"org_id": {msOrgID}, "session_id": {session}}
	if _, err := get(u.Tags+"?"+q.Encode(), false); err != nil {
		return "", fmt.Errorf("vlscppe: %w", err)
	}
	q = url.Values{"instanceId": {msInstanceID}, "PageId": {"si"}, "session_id": {session}}
	js, err := get(u.OvDf+"/mdt.js?"+q.Encode(), false)
	if err != nil {
		return "", fmt.Errorf("ov-df: %w", err)
	}
	w, rt := ovdfW.FindSubmatch(js), ovdfRticks.FindSubmatch(js)
	if w == nil || rt == nil {
		return "", errors.New("ov-df: unexpected response")
	}
	q = url.Values{"session_id": {session}, "CustomerId": {msInstanceID}, "PageId": {"si"}, "w": {string(w[1])},
		"mdt": {strconv.FormatInt(time.Now().UnixMilli(), 10)}, "rticks": {string(rt[1])}}
	if _, err := get(u.OvDf+"/?"+q.Encode(), false); err != nil {
		return "", fmt.Errorf("ov-df: %w", err)
	}

	var skus struct {
		Skus []struct {
			ID       string `json:"Id"`
			Language string `json:"Language"`
		} `json:"Skus"`
		Errors []msError `json:"Errors"`
	}
	q = url.Values{"profile": {msProfileID}, "productEditionId": {strconv.Itoa(edition)}, "SKU": {"undefined"},
		"friendlyFileName": {"undefined"}, "Locale": {"en-US"}, "sessionID": {session}}
	var sku string
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		b, err := get(u.Connector+"/getskuinformationbyproductedition?"+q.Encode(), false)
		if err == nil {
			skus.Skus, skus.Errors = nil, nil
			err = json.Unmarshal(b, &skus)
		}
		if err == nil {
			err = msErr(skus.Errors)
		}
		if err == nil {
			for _, s := range skus.Skus {
				if strings.EqualFold(s.Language, language) {
					sku = s.ID
				}
			}
			if sku == "" {
				return "", fmt.Errorf("there is no Windows 11 in %s from Microsoft", language)
			}
			break
		}
		if attempt >= 2 {
			return "", fmt.Errorf("language versions: %w", err)
		}
	}

	var links struct {
		Options []struct {
			URI          string `json:"Uri"`
			DownloadType int    `json:"DownloadType"`
		} `json:"ProductDownloadOptions"`
		Errors []msError `json:"Errors"`
	}
	q = url.Values{"profile": {msProfileID}, "productEditionId": {"undefined"}, "SKU": {sku},
		"friendlyFileName": {"undefined"}, "Locale": {"en-US"}, "sessionID": {session}}
	b, err := get(u.Connector+"/GetProductDownloadLinksBySku?"+q.Encode(), true)
	if err != nil {
		return "", fmt.Errorf("download link: %w", err)
	}
	if err := json.Unmarshal(b, &links); err != nil {
		return "", fmt.Errorf("download link: %w", err)
	}
	if err := msErr(links.Errors); err != nil {
		return "", err
	}
	for _, o := range links.Options {
		if o.DownloadType == 1 && strings.HasPrefix(o.URI, "https://") { // 1 = x64
			return o.URI, nil
		}
	}
	return "", errors.New("no link for 64 bits from Microsoft")
}

func newSessionID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
