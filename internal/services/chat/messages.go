package chat

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// maxText is the longest message, in characters.
	maxText = 10000
	// quoteLen is how much of a message is shown in the answers to it.
	quoteLen = 200
	// pageSize is how many messages are read at a time.
	pageSize = 50
)

// Message is something someone has written.
type Message struct {
	ID      int64  `json:"id"`
	Channel int64  `json:"channel"`
	Author  string `json:"author"`
	Text    string `json:"text"`    // empty when deleted, or when there are only files
	Created int64  `json:"created"` // milliseconds since 1970
	Edited  int64  `json:"edited,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
	// ReplyTo is the message this one answers.
	ReplyTo *Quote `json:"replyTo,omitempty"`
	Files   []File `json:"files,omitempty"`
	// Mentions are the user names of those the text mentions.
	Mentions  []string   `json:"mentions,omitempty"`
	Reactions []Reaction `json:"reactions,omitempty"`
}

// Quote is the beginning of the message that is answered.
type Quote struct {
	ID      int64  `json:"id"`
	Author  string `json:"author"`
	Text    string `json:"text"`
	Deleted bool   `json:"deleted,omitempty"`
	// File is the name of its first file.
	File string `json:"file,omitempty"`
}

const messageColumns = `SELECT m.id, m.channel, m.author, m.text, m.created, m.edited, m.deleted, q.id, q.author, substr(q.text, 1, ?), q.deleted
	FROM messages m LEFT JOIN messages q ON q.id = m.reply_to `

func scanMessage(row interface{ Scan(...any) error }) (Message, error) {
	var m Message
	var id sql.NullInt64
	var author, text sql.NullString
	var deleted sql.NullBool
	err := row.Scan(&m.ID, &m.Channel, &m.Author, &m.Text, &m.Created, &m.Edited, &m.Deleted, &id, &author, &text, &deleted)
	if id.Valid {
		m.ReplyTo = &Quote{ID: id.Int64, Author: author.String, Text: text.String, Deleted: deleted.Bool}
	}
	return m, err
}

// addDetails fills in what is kept in other tables.
func addDetails(q querier, ms []Message) error {
	if err := addMentions(q, ms); err != nil {
		return err
	}
	if err := addReactions(q, ms); err != nil {
		return err
	}
	return withFiles(q, ms)
}

// message returns a message in a channel that uid may see, and the channel.
func message(q querier, uid string, id int64) (Message, Channel, error) {
	m, c, err := messageIn(q, uid, id)
	if err != nil {
		return m, c, err
	}
	ms := []Message{m}
	err = addDetails(q, ms)
	return ms[0], c, err
}

// messageIn is message without what is kept in other tables.
func messageIn(q querier, uid string, id int64) (Message, Channel, error) {
	m, err := scanMessage(q.QueryRow(messageColumns+"WHERE m.id = ?", quoteLen, id))
	if errors.Is(err, sql.ErrNoRows) {
		return m, Channel{}, errNotFound
	}
	if err != nil {
		return m, Channel{}, err
	}
	c, err := channel(q, uid, m.Channel)
	if err != nil {
		return Message{}, Channel{}, err
	}
	return m, c, nil
}

// Page is a part of a channel's messages, the oldest first.
type Page struct {
	Messages []Message `json:"messages"`
	// More says whether there are more in the direction that was asked for.
	More bool `json:"more"`
}

// Messages returns the messages right before before, or right after after.
// With neither it is the latest ones.
func (s *store) Messages(uid string, id, before, after int64) (p Page, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		if _, err := channel(tx, uid, id); err != nil {
			return err
		}
		q, args := "WHERE m.channel = ? ORDER BY m.id DESC LIMIT ?", []any{quoteLen, id, pageSize + 1}
		switch {
		case after > 0:
			q, args = "WHERE m.channel = ? AND m.id > ? ORDER BY m.id LIMIT ?", []any{quoteLen, id, after, pageSize + 1}
		case before > 0:
			q, args = "WHERE m.channel = ? AND m.id < ? ORDER BY m.id DESC LIMIT ?", []any{quoteLen, id, before, pageSize + 1}
		}
		rows, err := tx.Query(messageColumns+q, args...)
		ms, err := collect(rows, err, func(r *sql.Rows) (Message, error) { return scanMessage(r) })
		if err != nil {
			return err
		}
		if p.More = len(ms) > pageSize; p.More {
			ms = ms[:pageSize]
		}
		if after <= 0 {
			for i, j := 0, len(ms)-1; i < j; i, j = i+1, j-1 {
				ms[i], ms[j] = ms[j], ms[i]
			}
		}
		p.Messages = ms
		return addDetails(tx, ms)
	})
	return p, err
}

var errEmpty = badRequest("The message is empty.")

// checkText cleans the text. It may be empty in a message with files.
func checkText(text string, files bool) (string, error) {
	text = strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(text, "\uFFFD"), "\x00", ""))
	if text == "" && !files {
		return "", errEmpty
	}
	if utf8.RuneCountInString(text) > maxText {
		return "", badRequest("The message is too long. Split it, or put the text in a file.")
	}
	return text, nil
}

// Post writes a message, with files that uid has uploaded to the channel. The same nonce again returns the message that was
// written the first time, and isNew is then false.
func (s *store) Post(uid string, id int64, text string, replyTo int64, files []string, nonce string) (m Message, c Channel, isNew bool, err error) {
	if text, err = checkText(text, len(files) > 0); err != nil {
		return m, c, false, err
	}
	if len(files) > maxFiles {
		return m, c, false, badRequest(fmt.Sprintf("A message can have at most %d files.", maxFiles))
	}
	if len(nonce) > 64 {
		return m, c, false, badRequest("The nonce is too long.")
	}
	err = s.tx(func(tx *sql.Tx) error {
		if c, err = channel(tx, uid, id); err != nil {
			return err
		}
		if nonce != "" {
			var had, in int64
			err := tx.QueryRow("SELECT id, channel FROM messages WHERE author = ? AND nonce = ?", uid, nonce).Scan(&had, &in)
			if err == nil {
				if in != id {
					return badRequest("The nonce has been used.")
				}
				m, _, err = message(tx, uid, had)
				return err
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		if !c.CanWrite {
			return errForbidden
		}
		if replyTo > 0 {
			q, _, err := message(tx, uid, replyTo)
			if err != nil && !errors.Is(err, errNotFound) {
				return err
			}
			if err != nil || q.Channel != id {
				return badRequest("The message you are answering is not in this channel.")
			}
		}
		res, err := tx.Exec("INSERT INTO messages (channel, author, text, reply_to, nonce, created) VALUES (?, ?, ?, nullif(?, 0), nullif(?, ''), ?)",
			id, uid, text, max(replyTo, 0), nonce, s.now().UnixMilli())
		if err != nil {
			return err
		}
		mid, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if err := attach(tx, uid, id, mid, files); err != nil {
			return err
		}
		if err := index(tx, mid); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE members SET last_read = ? WHERE channel = ? AND uid = ?", mid, id, uid); err != nil {
			return err
		}
		isNew = true
		if err := saveMentions(tx, Message{ID: mid, Author: uid, Text: text}, c); err != nil {
			return err
		}
		m, _, err = message(tx, uid, mid)
		return err
	})
	return m, c, isNew, err
}

// Edit changes the text of one's own message.
func (s *store) Edit(uid string, id int64, text string) (m Message, c Channel, err error) {
	if text, err = checkText(text, true); err != nil {
		return m, c, err
	}
	err = s.tx(func(tx *sql.Tx) error {
		if m, c, err = message(tx, uid, id); err != nil {
			return err
		}
		if m.Author != uid || m.Deleted || !c.CanWrite {
			return errForbidden
		}
		if text == "" && len(m.Files) == 0 {
			return errEmpty
		}
		if _, err := tx.Exec("UPDATE messages SET text = ?, edited = ? WHERE id = ?", text, s.now().UnixMilli(), id); err != nil {
			return err
		}
		m.Text = text
		if err := saveMentions(tx, m, c); err != nil {
			return err
		}
		if err := index(tx, id); err != nil {
			return err
		}
		m, c, err = message(tx, uid, id)
		return err
	})
	return m, c, err
}

// Delete removes the text and files of a message for good: one's own, or anyone's in a
// channel for administrators. That a message has been there is still shown.
func (s *store) Delete(uid string, id int64) (m Message, c Channel, err error) {
	var files []string
	err = s.tx(func(tx *sql.Tx) error {
		if m, c, err = message(tx, uid, id); err != nil {
			return err
		}
		p, err := person(tx, uid)
		if err != nil {
			return err
		}
		if m.Author != uid && (!p.Admin || c.Kind == kindDirect) {
			return errForbidden
		}
		if _, err := tx.Exec("UPDATE messages SET text = '', deleted = 1 WHERE id = ?", id); err != nil {
			return err
		}
		for _, table := range []string{"mentions", "reactions"} {
			if _, err := tx.Exec("DELETE FROM "+table+" WHERE message = ?", id); err != nil {
				return err
			}
		}
		if files, err = dropFiles(tx, id); err != nil {
			return err
		}
		if err := index(tx, id); err != nil {
			return err
		}
		m, c, err = message(tx, uid, id)
		return err
	})
	if err == nil {
		s.remove(files)
	}
	return m, c, err
}
