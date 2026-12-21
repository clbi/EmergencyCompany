package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/plan"
	"github.com/clbi/emergencycompany/internal/services/vault"
)

// backupWords är 256 korta svenska ord utan å, ä och ö. 24 ord ger 192
// bitar.
//
//go:embed backupord.txt
var backupWordList string

var backupWords = strings.Fields(backupWordList)

const backupKeyWords = 24

// newBackupKey är en ny återställningsnyckel: 24 slumpade ord.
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

// normalizeBackupKey gör en inskriven nyckel jämförbar: gemener, ett
// mellanslag mellan orden, och å/ä/ö som a/a/o.
func normalizeBackupKey(s string) (string, error) {
	s = strings.NewReplacer("å", "a", "ä", "a", "ö", "o", "Å", "a", "Ä", "a", "Ö", "o").Replace(strings.ToLower(s))
	f := strings.Fields(s)
	if len(f) != backupKeyWords {
		return "", fmt.Errorf("the recovery key must have %d words, not %d", backupKeyWords, len(f))
	}
	for _, w := range f {
		ok := false
		for _, b := range backupWords {
			if w == b {
				ok = true
				break
			}
		}
		if !ok {
			return "", fmt.Errorf("%q is not in the word list; check the spelling", w)
		}
	}
	return strings.Join(f, " "), nil
}

// backupPassword är förrådens lösenord, återställningsnyckeln (ADR 0014).
func (env *Env) backupPassword() (string, error) {
	return env.Secrets.get("backup.losenord", newBackupKey)
}

// formatBackupKey delar nyckeln i sex rader med fyra numrerade ord.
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

// backupKeyStep skapar återställningsnyckeln, visar den en gång och lägger
// den i valvet.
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
		Help: "Without these 24 words no backup can be read, not even by you. Print them or copy them by hand, check them, and keep them off site together with the export package's passphrase. The key is shown only this once; a copy is put in the vault under \"Backup: återställningsnyckel\".\n\n" +
			formatBackupKey(key),
		Choices: []string{backupKeyConfirmed},
	}); err != nil {
		return err
	}
	if err := env.vaultPut(ctx, s, "delat/backup", vault.Entry{Title: "Backup: återställningsnyckel", Username: "24 ord", Value: key,
		Note:    "Krypterar alla backuper. Den utskrivna nyckeln är den som räknas, eftersom valvet självt finns i backupen.",
		Updated: time.Now().UTC(), UpdatedBy: "dirigenten"}); err != nil {
		return err
	}
	if key == "" {
		return errors.New("the recovery key is empty")
	}
	sc.Progress(1, "The recovery key is printed and is also in the vault under \"Backup: återställningsnyckel\".")
	return nil
}
