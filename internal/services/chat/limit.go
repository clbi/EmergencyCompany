package chat

import (
	"sync"
	"time"
)

const (
	// burst is how many changes someone can make at once, and perSecond how
	// many in the long run. It is far more than anyone does by hand, but keeps
	// one account from filling the chat and everyone's phones.
	burst     = 100
	perSecond = 3
)

// limiter counts what each person does.
type limiter struct {
	now func() time.Time

	mu   sync.Mutex
	left map[string]allowance
}

type allowance struct {
	n  float64
	at time.Time
}

func newLimiter() *limiter { return &limiter{now: time.Now, left: map[string]allowance{}} }

// allow says whether uid may do one more thing now. There is one entry for
// each person in the directory at most.
func (l *limiter) allow(uid string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a, ok := l.left[uid]
	if !ok {
		a = allowance{n: burst, at: now}
	}
	a.n = min(burst, a.n+max(0, now.Sub(a.at).Seconds())*perSecond)
	a.at = now
	ok = a.n >= 1
	if ok {
		a.n--
	}
	l.left[uid] = a
	return ok
}
