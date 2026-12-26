package chat

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// mentionAll mentions everyone in the channel, unless someone has it as user name.
const mentionAll = "all"

var (
	mentionRE = regexp.MustCompile(`@([A-Za-z0-9][A-Za-z0-9._-]*)`)
	// codeRE is code in a message, where an @ means something else.
	codeRE = regexp.MustCompile("(?s)```.*?```|`[^`\n]+`")
)

// mentioned finds the @user names in a text that are among uids. A name can be
// followed by a full stop, and an email address is not a mention. format.js
// finds the same ones when it shows the message.
func mentioned(text string, uids []string) []string {
	text = codeRE.ReplaceAllString(text, " ")
	out := []string{}
	for _, m := range mentionRE.FindAllStringSubmatchIndex(text, -1) {
		if r, _ := utf8.DecodeLastRuneInString(text[:m[0]]); m[0] > 0 && (unicode.IsLetter(r) || unicode.IsNumber(r) || strings.ContainsRune("_@./", r)) {
			continue
		}
		name := strings.ToLower(text[m[2]:m[3]])
		for name != "" && name != mentionAll && !slices.Contains(uids, name) {
			// Without what may be punctuation after the name, one at a time.
			if !strings.ContainsRune("._-", rune(name[len(name)-1])) {
				name = ""
				break
			}
			name = name[:len(name)-1]
		}
		switch {
		case name == "":
		case name == mentionAll && !slices.Contains(uids, name):
			return slices.Clone(uids)
		case !slices.Contains(out, name):
			out = append(out, name)
		}
	}
	return out
}

// saveMentions finds out who a message mentions: people in the channel, and
// those who were already mentioned if it is changed.
func saveMentions(tx *sql.Tx, m Message, c Channel) error {
	can := slices.Clone(c.Members)
	for _, uid := range m.Mentions {
		if !slices.Contains(can, uid) {
			can = append(can, uid)
		}
	}
	if _, err := tx.Exec("DELETE FROM mentions WHERE message = ?", m.ID); err != nil {
		return err
	}
	for _, uid := range mentioned(m.Text, can) {
		if uid == m.Author {
			continue
		}
		if _, err := tx.Exec("INSERT INTO mentions (uid, message) VALUES (?, ?)", uid, m.ID); err != nil {
			return err
		}
	}
	return nil
}

// addMentions fills in who the messages mention.
func addMentions(q querier, ms []Message) error {
	type row struct {
		message int64
		uid     string
	}
	rows, err := q.Query("SELECT message, uid FROM mentions WHERE message IN (SELECT value FROM json_each(?)) ORDER BY uid", messageIDs(ms))
	all, err := collect(rows, err, func(r *sql.Rows) (row, error) {
		var v row
		err := r.Scan(&v.message, &v.uid)
		return v, err
	})
	for _, v := range all {
		i := slices.IndexFunc(ms, func(m Message) bool { return m.ID == v.message })
		ms[i].Mentions = append(ms[i].Mentions, v.uid)
	}
	return err
}

// messageIDs are the messages' numbers, for json_each.
func messageIDs(ms []Message) string {
	ids := make([]int64, 0, len(ms))
	for _, m := range ms {
		ids = append(ids, m.ID)
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

// toNotify says who should be told about a new message: everyone in a
// conversation and for an announcement, otherwise those who are mentioned or
// answered.
func toNotify(m Message, c Channel) []string {
	out := []string{}
	for _, uid := range c.Members {
		if uid != m.Author && (c.Kind == kindDirect || c.Kind == kindInfo || slices.Contains(m.Mentions, uid) || (m.ReplyTo != nil && m.ReplyTo.Author == uid)) {
			out = append(out, uid)
		}
	}
	return out
}
