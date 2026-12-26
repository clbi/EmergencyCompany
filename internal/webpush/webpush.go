// Package webpush sends notifications to browsers and phones through the push
// services of the browser vendors (Web Push, RFC 8030). The content is
// encrypted for the receiving browser (RFC 8291), so the push service cannot
// read it, and the sender identifies itself with a VAPID key (RFC 8292).
//
// The address to send to comes from the user's browser and is therefore not
// trusted: only the known push services are accepted, see CheckEndpoint.
package webpush

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Subscription is one browser's subscription, in the JSON format that
// PushSubscription.toJSON() gives in the browser. The endpoint and the keys
// are secrets: anyone who knows them and has the VAPID key can send to the
// browser. Do not log them.
type Subscription struct {
	Endpoint string `json:"endpoint"`
	Keys     Keys   `json:"keys"`
}

// Keys are the browser's keys for the content, base64url-encoded.
type Keys struct {
	P256dh string `json:"p256dh"`
	Auth   string `json:"auth"`
}

// Check says whether the subscription can be used. Call it before saving a
// subscription that a browser has sent.
func (s Subscription) Check() error {
	if _, err := CheckEndpoint(s.Endpoint); err != nil {
		return err
	}
	_, _, err := s.Keys.decode()
	return err
}

// Urgency tells the push service whether it may wait in order to save the
// phone's battery.
type Urgency string

// The urgencies of RFC 8030, section 5.3.
const (
	VeryLow Urgency = "very-low"
	Low     Urgency = "low"
	Normal  Urgency = "normal"
	High    Urgency = "high"
)

// defaultTTL is how long the push service keeps a message for a device that is
// switched off, when the message does not say.
const defaultTTL = 24 * time.Hour

// Message is what is sent to a browser.
type Message struct {
	// Payload is given to the page's service worker, at most MaxPayload bytes.
	Payload []byte
	// TTL is how long the push service keeps the message for a device that
	// cannot be reached. Zero means a day.
	TTL time.Duration
	// Urgency is Normal if it is empty.
	Urgency Urgency
	// Topic makes the message replace an earlier one with the same topic that
	// has not been delivered yet. At most 32 characters from the base64url
	// alphabet. The push service can read it.
	Topic string
}

// ErrGone means that the subscription no longer exists, for example because
// the user has turned notifications off. Remove it.
var ErrGone = errors.New("the push subscription no longer exists")

// StatusError is an answer from the push service that says the message was not
// accepted.
type StatusError struct {
	Status int
	// Reason is the start of the push service's own explanation.
	Reason string
	// RetryAfter is how long the push service asks us to wait, zero if it does
	// not say.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	s := fmt.Sprintf("the push service answered %d", e.Status)
	if e.Reason != "" {
		s += fmt.Sprintf(": %q", e.Reason)
	}
	return s
}

// Temporary says whether it is worth sending the same message again later.
func (e *StatusError) Temporary() bool {
	return e.Status == http.StatusTooManyRequests || e.Status >= 500
}

// Sender sends messages. It can be used by several goroutines at once.
type Sender struct {
	vapid *vapid
	http  *http.Client
}

// NewSender creates a sender. contact is a mailto: or https: address where the
// push services can reach whoever runs the server. Apple refuses messages
// without one.
func NewSender(key *Key, contact string) (*Sender, error) {
	if key == nil {
		return nil, errors.New("a VAPID key is needed")
	}
	u, err := url.Parse(contact)
	if err != nil || (u.Scheme != "mailto" || u.Opaque == "") && (u.Scheme != "https" || u.Host == "") {
		return nil, errors.New("the contact must be a mailto: or https: address")
	}
	return &Sender{vapid: &vapid{key: key, contact: contact, now: time.Now}, http: newHTTPClient()}, nil
}

// Send encrypts the message and hands it to the push service. No error means
// that the push service has accepted it, not that it has reached the device.
// The error is ErrGone if the subscription should be removed, and a
// *StatusError if the push service refused the message for another reason.
func (s *Sender) Send(ctx context.Context, sub Subscription, m Message) error {
	u, err := CheckEndpoint(sub.Endpoint)
	if err != nil {
		return err
	}
	header, err := m.header()
	if err != nil {
		return err
	}
	body, err := encrypt(sub.Keys, m.Payload)
	if err != nil {
		return err
	}
	auth, err := s.vapid.authorization("https://" + u.Host)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return errors.New("the push request could not be created")
	}
	req.Header = header
	req.Header.Set("Authorization", auth)
	resp, err := s.http.Do(req)
	if err != nil {
		// The address in url.Error is a secret, so only keep the cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("%s could not be reached: %w", u.Host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return ErrGone
	}
	return &StatusError{
		Status:     resp.StatusCode,
		Reason:     reason(resp.Body),
		RetryAfter: retryAfter(resp.Header.Get("Retry-After"), time.Now()),
	}
}

func (m Message) header() (http.Header, error) {
	ttl := m.TTL
	if ttl == 0 {
		ttl = defaultTTL
	}
	if ttl < time.Second {
		return nil, errors.New("the message's TTL must be at least a second")
	}
	urgency := m.Urgency
	switch urgency {
	case "":
		urgency = Normal
	case VeryLow, Low, Normal, High:
	default:
		return nil, fmt.Errorf("unknown urgency %q", urgency)
	}
	h := http.Header{}
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Encoding", "aes128gcm")
	h.Set("TTL", strconv.FormatInt(int64(ttl/time.Second), 10))
	h.Set("Urgency", string(urgency))
	if m.Topic != "" {
		if len(m.Topic) > 32 || strings.Trim(m.Topic, base64urlAlphabet) != "" {
			return nil, errors.New("the topic must be at most 32 characters from the base64url alphabet")
		}
		h.Set("Topic", m.Topic)
	}
	return h, nil
}

const base64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// reason reads the push service's explanation. Apple's is {"reason": "..."}.
func reason(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 4096))
	var a struct {
		Reason string `json:"reason"`
	}
	if json.Unmarshal(b, &a) == nil && a.Reason != "" {
		b = []byte(a.Reason)
	}
	b = bytes.TrimSpace(b)
	return string(b[:min(len(b), 200)])
}

// retryAfter reads the header, which is either seconds or a time.
func retryAfter(v string, now time.Time) time.Duration {
	const most = 24 * time.Hour
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(min(max(n, 0), int(most/time.Second))) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), 0), most)
	}
	return 0
}

// decode64 decodes base64url with or without padding.
func decode64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}
