package agentapi

import (
	"net/http"
	"net/http/httptest"
)

// NewInProcessClient creates a client that calls a host agent's handler in the
// same process, without a network or TLS. It is the second adapter behind the
// conductor's host seam (the first is NewClient over mTLS): tests use it to
// run a host agent with a fake runtime in memory.
func NewInProcessClient(h http.Handler) *Client {
	return &Client{base: "http://in-process", http: &http.Client{Transport: handlerTransport{h}}}
}

// handlerTransport serves each request with the handler directly.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	res := rec.Result()
	res.Request = r
	return res, nil
}
