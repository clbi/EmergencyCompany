package klientagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/klientapi"
)

// AdminManager manages the local administrator account (ADR 0016).
type AdminManager interface {
	// SetLocalAdmin creates the account or changes its password, enables it
	// and adds it to the group Administrators (S-1-5-32-544).
	SetLocalAdmin(ctx context.Context, name, password string) error
	// DisableBuiltinAdmin disables the account with RID 500.
	DisableBuiltinAdmin(ctx context.Context) error
}

// BitLockerManager manages the encryption of the system disk (ADR 0016).
type BitLockerManager interface {
	// BitLockerRecovery makes sure the system disk has a recovery key
	// and gives the volume and the key. Without a TPM it gives ErrNoTPM.
	BitLockerRecovery(ctx context.Context) (volume, recovery string, err error)
	// EnableBitLocker turns on encryption with the TPM if it is off, and gives
	// the state, for example "encrypted".
	EnableBitLocker(ctx context.Context) (status string, err error)
}

// ErrNoTPM means that the computer lacks a TPM that BitLocker can use.
var ErrNoTPM = errors.New("no TPM")

const secretsStateFile = "hemligheter.json"

type secretsState struct {
	AdminName    string    `json:"adminName,omitempty"`
	AdminRotated time.Time `json:"adminRotated,omitempty"`
	// BitLocker is the SHA-256 of the most recently escrowed recovery key.
	BitLocker string `json:"bitlocker,omitempty"`
}

func (a *Agent) secretsState() secretsState {
	var st secretsState
	if b, err := os.ReadFile(filepath.Join(a.Dir, secretsStateFile)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func (a *Agent) saveSecretsState(st secretsState) error {
	b, _ := json.Marshal(st)
	return os.WriteFile(filepath.Join(a.Dir, secretsStateFile), b, 0o600)
}

// escrow hands a secret to client management.
func (a *Agent) escrow(ctx context.Context, e klientapi.Escrow) error {
	var out map[string]string
	return a.post(ctx, a.client, "/v1/escrow", e, &out)
}

// localAdmin makes sure the administrator account exists with a password that
// client management has, changes the password after RotateDays and disables
// the built-in administrator. The password is always escrowed before it is set.
func (a *Agent) localAdmin(ctx context.Context, la *klientapi.LocalAdmin) {
	m, ok := a.Sys.(AdminManager)
	if la == nil || !ok {
		return
	}
	st := a.secretsState()
	days := la.RotateDays
	if days <= 0 {
		days = 30
	}
	if st.AdminName != la.Name || time.Since(st.AdminRotated) >= time.Duration(days)*24*time.Hour {
		pw, err := newPassword(24)
		if err != nil {
			a.fail("administrator account: %v", err)
			return
		}
		if err := a.escrow(ctx, klientapi.Escrow{Kind: klientapi.EscrowAdmin, Name: la.Name, Secret: pw}); err != nil {
			a.fail("administrator account: escrow the password: %v", err)
			return
		}
		if err := m.SetLocalAdmin(ctx, la.Name, pw); err != nil {
			a.fail("administrator account %s: %v", la.Name, err)
			return
		}
		st.AdminName, st.AdminRotated = la.Name, time.Now().UTC()
		if err := a.saveSecretsState(st); err != nil {
			a.fail("administrator account: %v", err)
		}
		a.log().Info("local administrator account ready", "account", la.Name)
	}
	if err := m.DisableBuiltinAdmin(ctx); err != nil {
		a.fail("disable the built-in administrator: %v", err)
	}
}

// bitLocker escrows the recovery key and then turns on encryption.
func (a *Agent) bitLocker(ctx context.Context, on bool) {
	m, ok := a.Sys.(BitLockerManager)
	if !on || !ok {
		return
	}
	vol, rec, err := m.BitLockerRecovery(ctx)
	if errors.Is(err, ErrNoTPM) {
		a.bitlockerStatus = "no TPM"
		return
	}
	if err != nil {
		a.bitlockerStatus = "error"
		a.fail("BitLocker: %v", err)
		return
	}
	st := a.secretsState()
	sum := sha256.Sum256([]byte(rec))
	if hex.EncodeToString(sum[:]) != st.BitLocker {
		if err := a.escrow(ctx, klientapi.Escrow{Kind: klientapi.EscrowBitLocker, Name: vol, Secret: rec}); err != nil {
			a.bitlockerStatus = "error"
			a.fail("BitLocker: escrow the recovery key: %v", err)
			return
		}
		st.BitLocker = hex.EncodeToString(sum[:])
		if err := a.saveSecretsState(st); err != nil {
			a.fail("BitLocker: %v", err)
			return
		}
		a.log().Info("BitLocker recovery key handed in", "volume", vol)
	}
	status, err := m.EnableBitLocker(ctx)
	if err != nil {
		a.bitlockerStatus = "error"
		a.fail("BitLocker: %v", err)
		return
	}
	a.bitlockerStatus = status
}

// newPassword gives a random password with upper and lower case letters, digits
// and symbols, without characters that are easy to confuse.
func newPassword(n int) (string, error) {
	sets := []string{"ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "-_.!+=#"}
	all := strings.Join(sets, "")
	pick := func(s string) (byte, error) {
		i, err := rand.Int(rand.Reader, big.NewInt(int64(len(s))))
		if err != nil {
			return 0, err
		}
		return s[i.Int64()], nil
	}
	b := make([]byte, 0, n)
	for _, s := range sets {
		c, err := pick(s)
		if err != nil {
			return "", err
		}
		b = append(b, c)
	}
	for len(b) < n {
		c, err := pick(all)
		if err != nil {
			return "", err
		}
		b = append(b, c)
	}
	// Shuffle so that the classes are not always first.
	for i := len(b) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		b[i], b[j.Int64()] = b[j.Int64()], b[i]
	}
	return string(b), nil
}

// SetLocalAdmin remembers the account on a simulated computer.
func (s *Simulated) SetLocalAdmin(_ context.Context, name, password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	st.LocalAdmin = name + ":" + password
	return s.save(st)
}

// DisableBuiltinAdmin remembers that the built-in administrator is disabled.
func (s *Simulated) DisableBuiltinAdmin(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	st.BuiltinDisabled = true
	return s.save(st)
}

// BitLockerRecovery gives a fixed key on a simulated Windows computer.
func (s *Simulated) BitLockerRecovery(context.Context) (string, string, error) {
	return "C:", "111111-222222-333333-444444-555555-666666-777777-888888", nil
}

// EnableBitLocker pretends that the disk is encrypted.
func (s *Simulated) EnableBitLocker(context.Context) (string, error) {
	return "encrypted", nil
}
