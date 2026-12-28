package media

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SourceUbuntu is Ubuntu Desktop 26.04 LTS, 64-bit, from releases.ubuntu.com
// (ADR 0048). The host picks the latest point release itself.
const SourceUbuntu = "ubuntu:26.04-desktop"

// UbuntuReleases is the directory with the ISO and its SHA256SUMS.
const UbuntuReleases = "https://releases.ubuntu.com/26.04/"

var ubuntuISO = regexp.MustCompile(`(?m)^([0-9a-f]{64}) [ *](ubuntu-26\.04(?:\.(\d+))?-desktop-amd64\.iso)$`)

// ubuntuLink reads SHA256SUMS in dir and gives the link to the latest point
// release and its checksum.
func (s *Store) ubuntuLink(ctx context.Context, dir string) (link, sum string, err error) {
	if dir == "" {
		dir = UbuntuReleases
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dir+"SHA256SUMS", nil)
	if err != nil {
		return "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("%sSHA256SUMS: %s", dir, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", "", err
	}
	latest := -1
	for _, m := range ubuntuISO.FindAllStringSubmatch(strings.ReplaceAll(string(b), "\r", ""), -1) {
		n, _ := strconv.Atoi(m[3]) // empty for 26.04 itself
		if n > latest {
			latest, link, sum = n, dir+m[2], m[1]
		}
	}
	if latest < 0 {
		return "", "", errors.New("there is no desktop ISO in SHA256SUMS")
	}
	return link, sum, nil
}
