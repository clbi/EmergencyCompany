package collector

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // S3 requires Content-MD5 for buckets with Object Lock
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// S3 is a bucket at any provider with the S3 protocol. The key only needs
// the right to put objects (s3:PutObject), so that whoever takes over the
// collector's computer can neither read nor delete the packages.
type S3 struct {
	// Endpoint is for example https://s3.eu-north-1.amazonaws.com.
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	Bucket   string `json:"bucket"`
	// Prefix is a folder in the bucket, or empty.
	Prefix    string `json:"prefix,omitempty"`
	AccessKey string `json:"accessKey"`
	SecretKey string `json:"secretKey"`
}

var bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

func (s S3) check() error {
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return errors.New("the S3 address should look like https://s3.eu-north-1.amazonaws.com, without the bucket")
	}
	if !bucketRE.MatchString(s.Bucket) {
		return errors.New("the name of the S3 bucket is missing or invalid")
	}
	if s.Region == "" || s.AccessKey == "" || s.SecretKey == "" {
		return errors.New("the S3 region, access key and secret key are needed")
	}
	return nil
}

// awsEscape escapes a path the way signature version 4 wants it.
func awsEscape(p string) string {
	var b strings.Builder
	for _, c := range []byte(p) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~/", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func hmacSHA256(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

// sign adds signature version 4 to the request.
func (s S3) sign(r *http.Request, payloadHash string, now time.Time) {
	date, day := now.UTC().Format("20060102T150405Z"), now.UTC().Format("20060102")
	r.Header.Set("X-Amz-Date", date)
	r.Header.Set("X-Amz-Content-Sha256", payloadHash)
	headers := map[string]string{"host": r.URL.Host}
	for k, v := range r.Header {
		headers[strings.ToLower(k)] = strings.TrimSpace(strings.Join(v, ","))
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	slices.Sort(names)
	var canon strings.Builder
	for _, n := range names {
		canon.WriteString(n + ":" + headers[n] + "\n")
	}
	signed := strings.Join(names, ";")
	request := strings.Join([]string{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, canon.String(), signed, payloadHash}, "\n")
	sum := sha256.Sum256([]byte(request))
	scope := day + "/" + s.Region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	key := hmacSHA256(hmacSHA256(hmacSHA256(hmacSHA256([]byte("AWS4"+s.SecretKey), day), s.Region), "s3"), "aws4_request")
	r.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s,SignedHeaders=%s,Signature=%s",
		s.AccessKey, scope, signed, hex.EncodeToString(hmacSHA256(key, toSign))))
}

func (s S3) send(ctx context.Context, hc *http.Client, name string, data []byte, now time.Time) error {
	object := strings.Trim(s.Prefix, "/")
	if object != "" {
		object += "/"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(s.Endpoint, "/")+"/"+s.Bucket+"/"+awsEscape(object+name), bytes.NewReader(data))
	if err != nil {
		return err
	}
	sum := md5.Sum(data) //nolint:gosec // see the import
	req.Header.Set("Content-Md5", base64.StdEncoding.EncodeToString(sum[:]))
	payload := sha256.Sum256(data)
	s.sign(req, hex.EncodeToString(payload[:]), now)
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 500))
		return fmt.Errorf("the bucket answered %s: %s", res.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}
