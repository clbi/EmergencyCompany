package chat

import (
	"database/sql"
	"net/http"
	"slices"

	"github.com/clbi/emergencycompany/internal/weblogin"
)

// reactions are the ones there are to choose among. With a fixed list nobody
// can use a reaction to write something.
var reactions = []string{"👍", "❤️", "😂", "🎉", "✅", "👀", "🙏", "😮", "😢", "👎"}

// Reaction is an emoji on a message and who has put it there, the first one first.
type Reaction struct {
	Emoji  string   `json:"emoji"`
	People []string `json:"people"`
}

// addReactions fills in the messages' reactions, in the order they came.
func addReactions(q querier, ms []Message) error {
	type row struct {
		message    int64
		emoji, uid string
	}
	rows, err := q.Query("SELECT message, emoji, uid FROM reactions WHERE message IN (SELECT value FROM json_each(?)) ORDER BY id", messageIDs(ms))
	all, err := collect(rows, err, func(r *sql.Rows) (row, error) {
		var v row
		err := r.Scan(&v.message, &v.emoji, &v.uid)
		return v, err
	})
	for _, v := range all {
		m := &ms[slices.IndexFunc(ms, func(m Message) bool { return m.ID == v.message })]
		i := slices.IndexFunc(m.Reactions, func(r Reaction) bool { return r.Emoji == v.emoji })
		if i < 0 {
			i = len(m.Reactions)
			m.Reactions = append(m.Reactions, Reaction{Emoji: v.emoji})
		}
		m.Reactions[i].People = append(m.Reactions[i].People, v.uid)
	}
	return err
}

// React puts uid's reaction on a message, or takes it away. Everyone in the
// channel may react, also to announcements, where they cannot write.
func (s *store) React(uid string, id int64, emoji string, on bool) (m Message, c Channel, err error) {
	if !slices.Contains(reactions, emoji) {
		return m, c, badRequest("There is no such reaction.")
	}
	err = s.tx(func(tx *sql.Tx) error {
		if m, c, err = message(tx, uid, id); err != nil {
			return err
		}
		if !c.Member || c.Archived || m.Deleted {
			return errForbidden
		}
		q := "DELETE FROM reactions WHERE message = ? AND uid = ? AND emoji = ?"
		if on {
			q = "INSERT OR IGNORE INTO reactions (message, uid, emoji) VALUES (?, ?, ?)"
		}
		if _, err := tx.Exec(q, id, uid, emoji); err != nil {
			return err
		}
		m, c, err = message(tx, uid, id)
		return err
	})
	return m, c, err
}

func (s *server) react(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct {
		Emoji string
		On    bool
	}
	if !s.input(w, r, &v) {
		return
	}
	m, c, err := s.st.React(uid, id(r), v.Emoji, v.On)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.hub.send(event{Type: "message", Message: &m}, c.Members...)
	weblogin.WriteJSON(w, http.StatusOK, m)
}
