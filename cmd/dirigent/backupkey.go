package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/vault"
)

// backupWords are 256 short English words. 24 words give 192 bits.
//
//go:embed backupord.txt
var backupWordList string

var backupWords = strings.Fields(backupWordList)

// legacyBackupWords are the Swedish words that recovery keys from older
// versions consist of. They are still accepted when a key is typed in.
//
//go:embed backupord_sv.txt
var legacyBackupWordList string

var legacyBackupWords = strings.Fields(legacyBackupWordList)

const backupKeyWords = 24

// newBackupKey is a new recovery key: 24 random words.
func newBackupKey() (string, error) {
	if len(backupWords) != 256 {
		return "", fmt.Errorf("the word list has %d words, not 256", len(backupWords))
	}
	w := make([]string, backupKeyWords)
	for i := range w {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(backupWords))))
		if err != nil {
			return "", err
		}
		w[i] = backupWords[n.Int64()]
	}
	return strings.Join(w, " "), nil
}

// normalizeBackupKey makes a typed key comparable: lower case, one space
// between the words, and å/ä/ö as a/a/o (keys from older versions are Swedish words).
func normalizeBackupKey(s string) (string, error) {
	s = strings.NewReplacer("å", "a", "ä", "a", "ö", "o", "Å", "a", "Ä", "a", "Ö", "o").Replace(strings.ToLower(s))
	f := strings.Fields(s)
	if len(f) != backupKeyWords {
		return "", fmt.Errorf("the recovery key must have %d words, not %d", backupKeyWords, len(f))
	}
	for _, w := range f {
		if !slices.Contains(backupWords, w) && !slices.Contains(legacyBackupWords, w) {
			return "", fmt.Errorf("%q is not in the word list; check the spelling", w)
		}
	}
	return strings.Join(f, " "), nil
}

// backupPassword is the repositories' password, the recovery key (ADR 0014).
func (env *Env) backupPassword() (string, error) {
	return env.Secrets.get("backup.losenord", newBackupKey)
}

// formatBackupKey splits the key into six lines with four numbered words.
func formatBackupKey(key string) string {
	f := strings.Fields(key)
	var b strings.Builder
	for i, w := range f {
		if i%4 == 0 && i > 0 {
			b.WriteString("\n")
		} else if i > 0 {
			b.WriteString("   ")
		}
		fmt.Fprintf(&b, "%2d. %s", i+1, w)
	}
	return b.String()
}

const backupKeyConfirmed = "I have printed the key"

// backupKeyStep creates the recovery key, shows it once and puts it in the
// vault.
func (env *Env) backupKeyStep(ctx context.Context, sc *plan.StepContext) error {
	s, err := env.site(ctx, sc, true)
	if err != nil {
		return err
	}
	key, err := env.backupPassword()
	if err != nil {
		return err
	}
	if _, err := sc.Ask(ctx, plan.Question{
		ID:     "backup.nyckel",
		Prompt: "Print the recovery key and give it to the company's management",
		Help: "Without these 24 words no backup can be read, not even by you. Print them or copy them by hand, check them, and keep them off site together with the export package's passphrase. The key is shown only this once; a copy is put in the vault under \"Backup: recovery key\", which only the group admins can see.\n\n" +
			formatBackupKey(key),
		Choices: []string{backupKeyConfirmed},
	}); err != nil {
		return err
	}
	if err := env.vaultPut(ctx, s, "tjanster/backup-recovery-key", vault.Entry{Title: "Backup: recovery key", Username: "24 words", Value: key,
		Note:    "Encrypts all backups. The printed key is the one that counts, because the vault itself is in the backup.",
		Updated: time.Now().UTC(), UpdatedBy: "conductor"}); err != nil {
		return err
	}
	if key == "" {
		return errors.New("the recovery key is empty")
	}
	sc.Progress(1, "The recovery key is printed and is also in the vault under \"Backup: recovery key\".")
	return nil
}
