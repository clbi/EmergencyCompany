package chat

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	_ "modernc.org/sqlite" // the database driver
)

// migrations are run once each, in order; the database's user_version says how
// many have been run. Never change one that has been released: add a new one.
var migrations = []string{
	`CREATE TABLE people (
		uid    TEXT PRIMARY KEY,
		number INTEGER NOT NULL,
		name   TEXT NOT NULL,
		title  TEXT NOT NULL,
		admin  INTEGER NOT NULL,
		active INTEGER NOT NULL,
		gone   INTEGER NOT NULL DEFAULT 0 -- deleted from the directory
	) STRICT;
	CREATE TABLE channels (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		kind       TEXT NOT NULL,
		name       TEXT NOT NULL,
		topic      TEXT NOT NULL DEFAULT '',
		key        TEXT UNIQUE, -- what the channel belongs to, for those the chat creates
		archived   INTEGER NOT NULL DEFAULT 0,
		created_by TEXT REFERENCES people(uid) ON UPDATE CASCADE,
		created    INTEGER NOT NULL
	) STRICT;
	CREATE TABLE messages (
		id       INTEGER PRIMARY KEY AUTOINCREMENT,
		channel  INTEGER NOT NULL REFERENCES channels(id),
		author   TEXT NOT NULL REFERENCES people(uid) ON UPDATE CASCADE,
		text     TEXT NOT NULL,
		reply_to INTEGER REFERENCES messages(id),
		nonce    TEXT, -- from the client, so that a message sent again is not doubled
		created  INTEGER NOT NULL,
		edited   INTEGER NOT NULL DEFAULT 0,
		deleted  INTEGER NOT NULL DEFAULT 0,
		UNIQUE (author, nonce)
	) STRICT;
	CREATE INDEX messages_channel ON messages(channel, id);
	CREATE TABLE members (
		channel   INTEGER NOT NULL REFERENCES channels(id),
		uid       TEXT NOT NULL REFERENCES people(uid) ON UPDATE CASCADE,
		last_read INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (channel, uid)
	) STRICT, WITHOUT ROWID;
	CREATE INDEX members_uid ON members(uid);
	CREATE TABLE sessions (
		id      TEXT PRIMARY KEY, -- the hash of the cookie
		uid     TEXT NOT NULL,
		expires INTEGER NOT NULL
	) STRICT, WITHOUT ROWID;
	CREATE INDEX sessions_uid ON sessions(uid);
	CREATE TABLE mentions (
		uid     TEXT NOT NULL REFERENCES people(uid) ON UPDATE CASCADE,
		message INTEGER NOT NULL REFERENCES messages(id),
		PRIMARY KEY (uid, message)
	) STRICT, WITHOUT ROWID;
	CREATE INDEX mentions_message ON mentions(message);
	CREATE TABLE reactions (
		id      INTEGER PRIMARY KEY, -- the order they came in
		message INTEGER NOT NULL REFERENCES messages(id),
		uid     TEXT NOT NULL REFERENCES people(uid) ON UPDATE CASCADE,
		emoji   TEXT NOT NULL,
		UNIQUE (message, uid, emoji)
	) STRICT;
	CREATE INDEX reactions_uid ON reactions(uid);
	CREATE TABLE push ( -- the browsers that want notifications
		session  TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
		endpoint TEXT NOT NULL UNIQUE,
		p256dh   TEXT NOT NULL,
		auth     TEXT NOT NULL
	) STRICT, WITHOUT ROWID;
	CREATE TABLE files (
		id       TEXT PRIMARY KEY, -- random, and the name on the disk
		channel  INTEGER NOT NULL REFERENCES channels(id),
		uploader TEXT NOT NULL REFERENCES people(uid) ON UPDATE CASCADE,
		message  INTEGER REFERENCES messages(id), -- null until it is sent
		position INTEGER NOT NULL DEFAULT 0, -- in the message
		name     TEXT NOT NULL,
		size     INTEGER NOT NULL,
		image    TEXT NOT NULL, -- the content type of a picture that is shown, otherwise empty
		width    INTEGER NOT NULL,
		height   INTEGER NOT NULL,
		created  INTEGER NOT NULL
	) STRICT, WITHOUT ROWID;
	CREATE INDEX files_message ON files(message);
	CREATE INDEX files_unsent ON files(uploader) WHERE message IS NULL;
	-- The rowid is the message's id. Å, ä and ö are letters of their own.
	CREATE VIRTUAL TABLE search USING fts5(text, files, tokenize = 'unicode61 remove_diacritics 0');
	-- What is deleted is really gone from the index.
	INSERT INTO search (search, rank) VALUES ('secure-delete', 1);`,
}

// Errors that are the caller's; anything else is a fault in the chat.
var (
	errNotFound  = errors.New("it does not exist, or you may not see it")
	errForbidden = errors.New("you may not do that")
)

// badRequest is an error whose text tells the user what to change.
type badRequest string

func (e badRequest) Error() string { return string(e) }

// store is the chat's database, and the files next to it. It uses one connection, so a method must be
// done with its rows before the next question.
type store struct {
	db      *sql.DB
	now     func() time.Time
	files   string // the directory with the files
	minFree uint64

	mu      sync.Mutex
	coming  map[string]int // how many files each person is uploading now
	claimed uint64         // the room on the disk that those files need
}

func openStore(path string) (*store, error) {
	if err := os.MkdirAll(filepath.Join(filepath.Dir(path), "files"), 0o700); err != nil {
		return nil, err
	}
	// The file is created here so that only the service can read it; SQLite
	// gives its other files the same permissions.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	q := url.Values{"_pragma": {"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(FULL)", "foreign_keys(1)", "secure_delete(1)", "temp_store(MEMORY)"},
		"_txlock": {"immediate"}}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}).String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &store{db: db, now: time.Now, files: filepath.Join(filepath.Dir(path), "files"), minFree: minFree, coming: map[string]int{}}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("the chat's database: %w", err)
	}
	return s, nil
}

func (s *store) Close() error { return s.db.Close() }

func (s *store) migrate() error {
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v > len(migrations) {
		return fmt.Errorf("it is from a newer version (%d, this program has %d)", v, len(migrations))
	}
	for ; v < len(migrations); v++ {
		if err := s.tx(func(tx *sql.Tx) error {
			if _, err := tx.Exec(migrations[v]); err != nil {
				return err
			}
			_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v+1))
			return err
		}); err != nil {
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
	}
	return nil
}

func (s *store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// querier is the database or a transaction in it.
type querier interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// collect reads all rows and closes them.
func collect[T any](rows *sql.Rows, err error, scan func(*sql.Rows) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []T{}
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func scanString(r *sql.Rows) (string, error) {
	var s string
	err := r.Scan(&s)
	return s, err
}

type personRow struct {
	Person
	gone bool
}

func allPeople(q querier) ([]personRow, error) {
	rows, err := q.Query("SELECT uid, number, name, title, admin, active, gone FROM people ORDER BY name COLLATE NOCASE, uid")
	return collect(rows, err, func(r *sql.Rows) (personRow, error) {
		var p personRow
		err := r.Scan(&p.UID, &p.Number, &p.Name, &p.Title, &p.Admin, &p.Active, &p.gone)
		return p, err
	})
}

// People are everyone who is or has been in the chat.
func (s *store) People() ([]Person, error) {
	rows, err := allPeople(s.db)
	out := make([]Person, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Person)
	}
	return out, err
}

func person(q querier, uid string) (Person, error) {
	p := Person{UID: uid}
	err := q.QueryRow("SELECT number, name, title, admin, active FROM people WHERE uid = ?", uid).Scan(&p.Number, &p.Name, &p.Title, &p.Admin, &p.Active)
	if errors.Is(err, sql.ErrNoRows) {
		return p, errNotFound
	}
	return p, err
}

// Person returns someone by user name.
func (s *store) Person(uid string) (Person, error) { return person(s.db, uid) }

// Sync brings the people, and the channels that follow the directory, up to
// date. It says whether anything changed, and who may no longer be signed in.
func (s *store) Sync(people []Person, groups []Group) (changed bool, out []string, err error) {
	err = s.tx(func(tx *sql.Tx) error {
		old, err := allPeople(tx)
		if err != nil {
			return err
		}
		known := map[string]personRow{}
		for _, p := range old {
			known[p.UID] = p
		}
		exec := func(query string, args ...any) error {
			changed = true
			_, err := tx.Exec(query, args...)
			return err
		}
		active := []string{}
		seen := map[string]bool{}
		for _, p := range people {
			seen[p.UID] = true
			if p.Active {
				active = append(active, p.UID)
			}
			o, ok := known[p.UID]
			if ok && (o.gone || o.Number != p.Number) {
				// Someone else has the user name now. The earlier person's
				// messages and conversations must not become theirs. A user name
				// cannot contain #.
				if err := exec("UPDATE channels SET key = NULL WHERE kind = ? AND id IN (SELECT channel FROM members WHERE uid = ?)", kindDirect, p.UID); err != nil {
					return err
				}
				if err := exec("UPDATE people SET uid = uid || '#' || (SELECT count(*) FROM people WHERE uid LIKE ? || '#%'), active = 0, gone = 1 WHERE uid = ?", p.UID, p.UID); err != nil {
					return err
				}
				out = append(out, p.UID)
				ok = false
			}
			switch {
			case !ok:
				err = exec("INSERT INTO people (uid, number, name, title, admin, active) VALUES (?, ?, ?, ?, ?, ?)", p.UID, p.Number, p.Name, p.Title, p.Admin, p.Active)
			case o.Person != p:
				err = exec("UPDATE people SET name = ?, title = ?, admin = ?, active = ? WHERE uid = ?", p.Name, p.Title, p.Admin, p.Active, p.UID)
			}
			if err != nil {
				return err
			}
			if ok && o.Active && !p.Active {
				out = append(out, p.UID)
			}
		}
		for _, o := range old {
			if !seen[o.UID] && !o.gone {
				if err := exec("UPDATE people SET active = 0, admin = 0, gone = 1 WHERE uid = ?", o.UID); err != nil {
					return err
				}
				out = append(out, o.UID)
			}
		}
		for _, uid := range out {
			if err := exec("DELETE FROM sessions WHERE uid = ?", uid); err != nil {
				return err
			}
		}

		follow := []managed{{key: "all", kind: kindAll, name: "Everyone", members: active}, {key: "info", kind: kindInfo, name: "Announcements", members: active}}
		for _, g := range groups {
			m := managed{key: "group:" + g.Name, kind: kindGroup, name: g.Name}
			for _, uid := range g.Members {
				if slices.Contains(active, uid) {
					m.members = append(m.members, uid)
				}
			}
			follow = append(follow, m)
		}
		c, err := s.syncChannels(tx, follow)
		changed = changed || c
		return err
	})
	return changed, out, err
}

// managed is a channel whose members come from the directory.
type managed struct {
	key, kind, name string
	members         []string
}

func (s *store) syncChannels(tx *sql.Tx, want []managed) (changed bool, err error) {
	exec := func(query string, args ...any) error {
		changed = true
		_, err := tx.Exec(query, args...)
		return err
	}
	type row struct {
		id  int64
		key string
	}
	rows, err := tx.Query("SELECT id, key FROM channels WHERE kind IN (?, ?, ?) AND key IS NOT NULL", kindAll, kindInfo, kindGroup)
	have, err := collect(rows, err, func(r *sql.Rows) (row, error) {
		var v row
		err := r.Scan(&v.id, &v.key)
		return v, err
	})
	if err != nil {
		return changed, err
	}
	wanted := map[string]bool{}
	for _, w := range want {
		wanted[w.key] = true
		i := slices.IndexFunc(have, func(r row) bool { return r.key == w.key })
		var id int64
		if i < 0 {
			if err := exec("INSERT INTO channels (kind, name, key, created) VALUES (?, ?, ?, ?)", w.kind, w.name, w.key, s.now().UnixMilli()); err != nil {
				return changed, err
			}
			if err := tx.QueryRow("SELECT id FROM channels WHERE key = ?", w.key).Scan(&id); err != nil {
				return changed, err
			}
		} else {
			id = have[i].id
		}
		now, err := members(tx, id)
		if err != nil {
			return changed, err
		}
		for _, uid := range w.members {
			if slices.Contains(now, uid) {
				continue
			}
			// What was written before someone came is not unread, except the
			// announcements, which are for new people too.
			if err := exec("INSERT INTO members (channel, uid, last_read) VALUES (?, ?, CASE WHEN ? THEN 0 ELSE (SELECT coalesce(max(id), 0) FROM messages WHERE channel = ?) END)",
				id, uid, w.kind == kindInfo, id); err != nil {
				return changed, err
			}
		}
		for _, uid := range now {
			if !slices.Contains(w.members, uid) {
				if err := exec("DELETE FROM members WHERE channel = ? AND uid = ?", id, uid); err != nil {
					return changed, err
				}
			}
		}
	}
	// The channel of a group that is gone can still be read by those who were
	// in it, except the ones who have left the company. A new group with the
	// same name gets a channel of its own: its members may be others, and must
	// not see what was written in the earlier one.
	for _, r := range have {
		if !wanted[r.key] {
			if err := exec("UPDATE channels SET archived = 1, key = NULL WHERE id = ?", r.id); err != nil {
				return changed, err
			}
		}
	}
	return changed, nil
}

// SaveSession, Session and DeleteSession keep the sign-ins, so that they
// survive a restart (weblogin.SessionStore).
func (s *store) SaveSession(id, uid string, expires time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM sessions WHERE expires < ?", s.now().Unix()); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO sessions (id, uid, expires) VALUES (?, ?, ?)", id, uid, expires.Unix())
		return err
	})
}

// Session returns the user of a session, or "" if it does not exist, has
// expired, or the account is no longer active.
func (s *store) Session(id string) (string, error) {
	var uid string
	err := s.db.QueryRow("SELECT s.uid FROM sessions s JOIN people p ON p.uid = s.uid WHERE s.id = ? AND s.expires >= ? AND p.active", id, s.now().Unix()).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return uid, err
}

// DeleteSessions ends all of someone's sessions.
func (s *store) DeleteSessions(uid string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE uid = ?", uid)
	return err
}

// DeleteSession ends a session.
func (s *store) DeleteSession(id string) error {
	_, err := s.db.Exec("DELETE FROM sessions WHERE id = ?", id)
	return err
}
