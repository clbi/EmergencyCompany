package chat

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The kinds of channels.
const (
	kindAll     = "all"     // everyone in the company
	kindInfo    = "info"    // everyone reads, administrators write
	kindGroup   = "group"   // the members of a group in the directory
	kindOpen    = "open"    // anyone may join
	kindPrivate = "private" // by invitation
	kindDirect  = "direct"  // a conversation between a few people
)

const (
	maxName   = 60
	maxTopic  = 250
	maxDirect = 9 // people in a direct conversation, oneself included
)

// Channel is a channel as one person sees it.
type Channel struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"` // empty for direct
	Topic    string `json:"topic,omitempty"`
	Archived bool   `json:"archived,omitempty"`
	// Member says whether the person is in the channel. An open channel can be
	// read without joining it.
	Member bool `json:"member"`
	// CanWrite and CanManage say what the person may do.
	CanWrite  bool `json:"canWrite"`
	CanManage bool `json:"canManage"`
	// Members are the user names, sorted.
	Members []string `json:"members"`
	// LastRead is the last message the person has read, LastMessage the last
	// there is, and Unread the number of messages by others in between.
	LastRead    int64 `json:"lastRead"`
	LastMessage int64 `json:"lastMessage"`
	Unread      int   `json:"unread"`
	// Mentions is how many of the unread messages mention the person.
	Mentions int `json:"mentions"`

	createdBy string
}

func members(q querier, channel int64) ([]string, error) {
	rows, err := q.Query("SELECT uid FROM members WHERE channel = ? ORDER BY uid", channel)
	return collect(rows, err, scanString)
}

// channelColumns are read by scanChannel. The parameters are the person's user
// name, three times.
const channelColumns = `SELECT c.id, c.kind, c.name, c.topic, c.archived, coalesce(c.created_by, ''), m.uid IS NOT NULL, coalesce(m.last_read, 0),
		coalesce((SELECT max(id) FROM messages WHERE channel = c.id), 0),
		CASE WHEN m.uid IS NULL THEN 0 ELSE (SELECT count(*) FROM messages x WHERE x.channel = c.id AND x.id > m.last_read AND x.author <> ? AND NOT x.deleted) END,
		(SELECT count(*) FROM mentions t JOIN messages x ON x.id = t.message WHERE t.uid = m.uid AND t.message > m.last_read AND x.channel = c.id),
		coalesce((SELECT admin FROM people WHERE uid = ?), 0)
	FROM channels c LEFT JOIN members m ON m.channel = c.id AND m.uid = ? `

func scanChannel(row interface{ Scan(...any) error }) (Channel, error) {
	var c Channel
	var admin bool
	if err := row.Scan(&c.ID, &c.Kind, &c.Name, &c.Topic, &c.Archived, &c.createdBy, &c.Member, &c.LastRead, &c.LastMessage, &c.Unread, &c.Mentions, &admin); err != nil {
		return c, err
	}
	c.CanWrite = c.Member && !c.Archived && (c.Kind != kindInfo || admin)
	return c, nil
}

// channel returns the channel as uid sees it. One that uid may not see does
// not exist, also for administrators. Every request about a channel or a
// message in it goes through here.
func channel(q querier, uid string, id int64) (Channel, error) {
	c, err := scanChannel(q.QueryRow(channelColumns+"WHERE c.id = ? AND (m.uid IS NOT NULL OR c.kind = ?)", uid, uid, uid, id, kindOpen))
	if errors.Is(err, sql.ErrNoRows) {
		return c, errNotFound
	}
	if err != nil {
		return c, err
	}
	p, err := person(q, uid)
	if err != nil {
		return c, err
	}
	c.setManage(p)
	c.Members, err = members(q, id)
	return c, err
}

func (c *Channel) setManage(p Person) {
	c.CanManage = (c.Kind == kindOpen || c.Kind == kindPrivate) && (p.Admin || (c.Member && c.createdBy == p.UID))
}

// Channel returns the channel as uid sees it.
func (s *store) Channel(uid string, id int64) (c Channel, err error) {
	err = s.tx(func(tx *sql.Tx) error { c, err = channel(tx, uid, id); return err })
	return c, err
}

// Channels lists what uid may see.
func (s *store) Channels(uid string) (out []Channel, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		p, err := person(tx, uid)
		if err != nil {
			return err
		}
		rows, err := tx.Query(channelColumns+"WHERE m.uid IS NOT NULL OR c.kind = ? ORDER BY c.name COLLATE NOCASE, c.id", uid, uid, uid, kindOpen)
		cs, err := collect(rows, err, func(r *sql.Rows) (Channel, error) { return scanChannel(r) })
		if err != nil {
			return err
		}
		byChannel := map[int64][]string{}
		type member struct {
			channel int64
			uid     string
		}
		rows, err = tx.Query("SELECT channel, uid FROM members ORDER BY uid")
		ms, err := collect(rows, err, func(r *sql.Rows) (member, error) {
			var m member
			err := r.Scan(&m.channel, &m.uid)
			return m, err
		})
		if err != nil {
			return err
		}
		for _, m := range ms {
			byChannel[m.channel] = append(byChannel[m.channel], m.uid)
		}
		out = []Channel{}
		for _, c := range cs {
			// A conversation is not shown to the others until something is written.
			if c.Kind == kindDirect && c.LastMessage == 0 && c.createdBy != uid {
				continue
			}
			// Someone's old open channel is only of interest to those in it.
			if c.Archived && !c.Member {
				continue
			}
			c.setManage(p)
			c.Members = byChannel[c.ID]
			if c.Members == nil {
				c.Members = []string{}
			}
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

// oneLine cleans a name or topic: one line without control characters.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)), " ")
}

func checkNames(tx *sql.Tx, id int64, kind, name, topic string) error {
	if name == "" {
		return badRequest("The channel needs a name.")
	}
	if utf8.RuneCountInString(name) > maxName || utf8.RuneCountInString(topic) > maxTopic {
		return badRequest("The name or the topic is too long.")
	}
	// Private channels are left out, since the answer would reveal their names.
	if kind != kindOpen {
		return nil
	}
	rows, err := tx.Query("SELECT name FROM channels WHERE id <> ? AND NOT archived AND kind NOT IN (?, ?)", id, kindPrivate, kindDirect)
	names, err := collect(rows, err, scanString)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) }) {
		return badRequest("There is already a channel with that name.")
	}
	return nil
}

// checkPeople returns uids sorted and without duplicates, if all are active.
func checkPeople(tx *sql.Tx, uids []string) ([]string, error) {
	uids = slices.Clone(uids)
	slices.Sort(uids)
	uids = slices.Compact(uids)
	for _, uid := range uids {
		if p, err := person(tx, uid); errors.Is(err, errNotFound) || (err == nil && !p.Active) {
			return nil, badRequest("Someone you chose has no account any more.")
		} else if err != nil {
			return nil, err
		}
	}
	return uids, nil
}

func addMembers(tx *sql.Tx, id int64, uids []string) error {
	for _, uid := range uids {
		if _, err := tx.Exec("INSERT OR IGNORE INTO members (channel, uid, last_read) VALUES (?, ?, (SELECT coalesce(max(id), 0) FROM messages WHERE channel = ?))", id, uid, id); err != nil {
			return err
		}
	}
	return nil
}

// CreateChannel creates an open or private channel with uid and others in it.
func (s *store) CreateChannel(uid, kind, name, topic string, others []string) (c Channel, err error) {
	if kind != kindOpen && kind != kindPrivate {
		return c, badRequest("The channel must be open or private.")
	}
	name, topic = oneLine(name), oneLine(topic)
	err = s.tx(func(tx *sql.Tx) error {
		if err := checkNames(tx, 0, kind, name, topic); err != nil {
			return err
		}
		uids, err := checkPeople(tx, append(slices.Clone(others), uid))
		if err != nil {
			return err
		}
		res, err := tx.Exec("INSERT INTO channels (kind, name, topic, created_by, created) VALUES (?, ?, ?, ?, ?)", kind, name, topic, uid, s.now().UnixMilli())
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if err := addMembers(tx, id, uids); err != nil {
			return err
		}
		c, err = channel(tx, uid, id)
		return err
	})
	return c, err
}

// Direct returns the conversation between uid and others, and creates it the
// first time.
func (s *store) Direct(uid string, others []string) (c Channel, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		uids := append(slices.Clone(others), uid)
		slices.Sort(uids)
		uids = slices.Compact(uids)
		if len(uids) < 2 || len(uids) > maxDirect {
			return badRequest("Choose between one and eight other people.")
		}
		key := "direct:" + strings.Join(uids, "|")
		var id int64
		err := tx.QueryRow("SELECT id FROM channels WHERE key = ?", key).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			if uids, err = checkPeople(tx, uids); err != nil {
				return err
			}
			res, err := tx.Exec("INSERT INTO channels (kind, name, key, created_by, created) VALUES (?, '', ?, ?, ?)", kindDirect, key, uid, s.now().UnixMilli())
			if err != nil {
				return err
			}
			if id, err = res.LastInsertId(); err != nil {
				return err
			}
			if err := addMembers(tx, id, uids); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		c, err = channel(tx, uid, id)
		return err
	})
	return c, err
}

// UpdateChannel changes the name and topic, or archives the channel.
func (s *store) UpdateChannel(uid string, id int64, name, topic string, archived bool) (c Channel, err error) {
	name, topic = oneLine(name), oneLine(topic)
	err = s.tx(func(tx *sql.Tx) error {
		if c, err = channel(tx, uid, id); err != nil {
			return err
		}
		if !c.CanManage {
			return errForbidden
		}
		if !archived {
			if err := checkNames(tx, id, c.Kind, name, topic); err != nil {
				return err
			}
		} else {
			name, topic = c.Name, c.Topic
		}
		if _, err := tx.Exec("UPDATE channels SET name = ?, topic = ?, archived = ? WHERE id = ?", name, topic, archived, id); err != nil {
			return err
		}
		c, err = channel(tx, uid, id)
		return err
	})
	return c, err
}

// AddMembers adds people to an open or private channel. Everyone in it may
// invite, and anyone may join an open one.
func (s *store) AddMembers(uid string, id int64, uids []string) (c Channel, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		if c, err = channel(tx, uid, id); err != nil {
			return err
		}
		joins := len(uids) == 1 && uids[0] == uid
		if (c.Kind != kindOpen && c.Kind != kindPrivate) || c.Archived || (!c.Member && !joins) {
			return errForbidden
		}
		if uids, err = checkPeople(tx, uids); err != nil {
			return err
		}
		if err := addMembers(tx, id, uids); err != nil {
			return err
		}
		c, err = channel(tx, uid, id)
		return err
	})
	return c, err
}

// RemoveMember removes who from a channel: oneself, or someone else for those
// who manage it.
func (s *store) RemoveMember(uid string, id int64, who string) error {
	return s.tx(func(tx *sql.Tx) error {
		c, err := channel(tx, uid, id)
		if err != nil {
			return err
		}
		if (c.Kind != kindOpen && c.Kind != kindPrivate) || (who != uid && !c.CanManage) {
			return errForbidden
		}
		_, err = tx.Exec("DELETE FROM members WHERE channel = ? AND uid = ?", id, who)
		return err
	})
}

// Read notes that uid has read the channel up to message, and returns the
// last read message.
func (s *store) Read(uid string, id, message int64) (last int64, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		c, err := channel(tx, uid, id)
		if err != nil {
			return err
		}
		last = max(c.LastRead, min(message, c.LastMessage))
		if !c.Member || last == c.LastRead {
			return nil
		}
		_, err = tx.Exec("UPDATE members SET last_read = ? WHERE channel = ? AND uid = ?", last, id, uid)
		return err
	})
	return last, err
}
