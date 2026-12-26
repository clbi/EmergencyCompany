package chat

import (
	"database/sql"
	"net/http"
	"strings"
	"unicode"

	"github.com/clbi/emergencycompany/internal/weblogin"
	"golang.org/x/text/unicode/norm"
)

const (
	// foundSize is how many found messages are read at a time.
	foundSize = 30
	maxWords  = 20
)

// index brings what is searched up to date with a message, after it has been
// written, changed or deleted.
func index(tx *sql.Tx, id int64) error {
	if _, err := tx.Exec("DELETE FROM search WHERE rowid = ?", id); err != nil {
		return err
	}
	var text, files string
	if err := tx.QueryRow("SELECT text, coalesce((SELECT group_concat(name, ' ') FROM files WHERE message = m.id), '') FROM messages m WHERE id = ?", id).Scan(&text, &files); err != nil {
		return err
	}
	if text == "" && files == "" {
		return nil
	}
	_, err := tx.Exec("INSERT INTO search (rowid, text, files) VALUES (?, ?, ?)", id, norm.NFC.String(text), files)
	return err
}

// match turns what someone has written into a question to the index: messages
// with words that begin with each of the words. It is empty if there are none.
func match(text string) string {
	words := strings.FieldsFunc(norm.NFC.String(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
	for i, w := range words {
		// With quotes, AND and NEAR are words like any other.
		words[i] = `"` + w + `"*`
	}
	return strings.Join(words[:min(len(words), maxWords)], " ")
}

// Search finds messages that uid may see, the latest first: in one channel, or
// in all that are in uid's list if in is 0. before is the last message of the
// previous page, or 0.
func (s *store) Search(uid, text string, in, before int64) (p Page, err error) {
	p.Messages = []Message{}
	words := match(text)
	if words == "" {
		return p, nil
	}
	err = s.tx(func(tx *sql.Tx) error {
		if in != 0 {
			if _, err := channel(tx, uid, in); err != nil {
				return err
			}
		}
		rows, err := tx.Query(messageColumns+`WHERE m.id IN (SELECT rowid FROM search WHERE search MATCH ?)
			AND m.channel IN (SELECT c.id FROM channels c LEFT JOIN members x ON x.channel = c.id AND x.uid = ?
				WHERE x.uid IS NOT NULL OR (c.kind = ? AND NOT c.archived))
			AND (? = 0 OR m.channel = ?) AND (? = 0 OR m.id < ?) AND NOT m.deleted
			ORDER BY m.id DESC LIMIT ?`, quoteLen, words, uid, kindOpen, in, in, before, before, foundSize+1)
		ms, err := collect(rows, err, func(r *sql.Rows) (Message, error) { return scanMessage(r) })
		if err != nil {
			return err
		}
		if p.More = len(ms) > foundSize; p.More {
			ms = ms[:foundSize]
		}
		p.Messages = ms
		return withFiles(tx, ms)
	})
	return p, err
}

// search is a POST so that what people look for does not end up in logs of
// addresses.
func (s *server) search(w http.ResponseWriter, r *http.Request, uid string) {
	var v struct {
		Text            string
		Channel, Before int64
	}
	if !s.input(w, r, &v) {
		return
	}
	p, err := s.st.Search(uid, v.Text, v.Channel, v.Before)
	if err != nil {
		s.fail(w, err)
		return
	}
	weblogin.WriteJSON(w, http.StatusOK, p)
}
