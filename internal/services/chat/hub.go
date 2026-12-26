package chat

import (
	"encoding/json"
	"slices"
	"sync"
)

// event is what is sent to an open page. Type is
//   - "message": Message is new or changed (also when it was deleted),
//   - "read": the person has read Channel up to LastRead on another page,
//   - "state": the channels or the people have changed; ask for /api/state.
type event struct {
	Type     string   `json:"type"`
	Message  *Message `json:"message,omitempty"`
	Channel  int64    `json:"channel,omitempty"`
	LastRead int64    `json:"lastRead,omitempty"`
	// Notify is who should be told about a new message.
	Notify []string `json:"notify,omitempty"`
}

// queue is how many events may wait for a slow page. If it is full the page
// is disconnected; it connects again and asks for what it missed.
const queue = 64

// maxPages is how many pages someone can have open at the same time.
const maxPages = 50

// subscriber is an open page.
type subscriber struct {
	uid string
	ch  chan []byte
}

// hub sends events to the open pages.
type hub struct {
	mu     sync.Mutex
	subs   map[*subscriber]struct{}
	closed bool
}

func newHub() *hub { return &hub{subs: map[*subscriber]struct{}{}} }

// subscribe adds a page. Its channel is closed when the page is disconnected,
// which it is at once if the person has too many.
func (h *hub) subscribe(uid string) *subscriber {
	s := &subscriber{uid: uid, ch: make(chan []byte, queue)}
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for o := range h.subs {
		if o.uid == uid {
			n++
		}
	}
	if h.closed || n >= maxPages {
		close(s.ch)
		return s
	}
	h.subs[s] = struct{}{}
	return s
}

func (h *hub) removeLocked(s *subscriber) {
	if _, ok := h.subs[s]; ok {
		delete(h.subs, s)
		close(s.ch)
	}
}

func (h *hub) unsubscribe(s *subscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.removeLocked(s)
}

// send sends e to the pages of uids.
func (h *hub) send(e event, uids ...string) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	h.each(func(s *subscriber) {
		if !slices.Contains(uids, s.uid) {
			return
		}
		select {
		case s.ch <- b:
		default:
			h.removeLocked(s)
		}
	})
}

// each calls fn for every page, with the lock held.
func (h *hub) each(fn func(*subscriber)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		fn(s)
	}
}

// changed tells everyone to ask for the state again.
func (h *hub) changed() {
	var all []string
	h.each(func(s *subscriber) { all = append(all, s.uid) })
	h.send(event{Type: "state"}, all...)
}

// drop disconnects the pages of uids.
func (h *hub) drop(uids ...string) {
	h.each(func(s *subscriber) {
		if slices.Contains(uids, s.uid) {
			h.removeLocked(s)
		}
	})
}

// close disconnects everyone and takes no more.
func (h *hub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for s := range h.subs {
		h.removeLocked(s)
	}
}
