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

// AdminManager sköter det lokala administratörskontot (ADR 0016).
type AdminManager interface {
	// SetLocalAdmin skapar kontot eller byter dess lösenord, slår på det
	// och lägger det i gruppen Administratörer (S-1-5-32-544).
	SetLocalAdmin(ctx context.Context, name, password string) error
	// DisableBuiltinAdmin stänger av kontot med RID 500.
	DisableBuiltinAdmin(ctx context.Context) error
}

// BitLockerManager sköter krypteringen av systemdisken (ADR 0016).
type BitLockerManager interface {
	// BitLockerRecovery ser till att systemdisken har en återställningsnyckel
	// och ger volymen och nyckeln. Utan TPM ger den ErrNoTPM.
	BitLockerRecovery(ctx context.Context) (volume, recovery string, err error)
	// EnableBitLocker slår på krypteringen med TPM om den är av, och ger
	// tillståndet, till exempel "krypterad".
	EnableBitLocker(ctx context.Context) (status string, err error)
}

// ErrNoTPM betyder att datorn saknar en TPM som BitLocker kan använda.
var ErrNoTPM = errors.New("ingen TPM")

const secretsStateFile = "hemligheter.json"

type secretsState struct {
	AdminName    string    `json:"adminName,omitempty"`
	AdminRotated time.Time `json:"adminRotated,omitempty"`
	// BitLocker är SHA-256 av den senast lämnade återställningsnyckeln.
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

// escrow lämnar en hemlighet till klienthanteringen.
func (a *Agent) escrow(ctx context.Context, e klientapi.Escrow) error {
	var out map[string]string
	return a.post(ctx, a.client, "/v1/escrow", e, &out)
}

// localAdmin ser till att administratörskontot finns med ett lösenord som
// klienthanteringen har, byter lösenordet efter RotateDays och stänger av
// den inbyggda administratören. Lösenordet lämnas alltid innan det sätts.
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
			a.fail("administratörskonto: %v", err)
			return
		}
		if err := a.escrow(ctx, klientapi.Escrow{Kind: klientapi.EscrowAdmin, Name: la.Name, Secret: pw}); err != nil {
			a.fail("administratörskonto: lämna lösenordet: %v", err)
			return
		}
		if err := m.SetLocalAdmin(ctx, la.Name, pw); err != nil {
			a.fail("administratörskonto %s: %v", la.Name, err)
			return
		}
		st.AdminName, st.AdminRotated = la.Name, time.Now().UTC()
		if err := a.saveSecretsState(st); err != nil {
			a.fail("administratörskonto: %v", err)
		}
		a.log().Info("lokalt administratörskonto klart", "konto", la.Name)
	}
	if err := m.DisableBuiltinAdmin(ctx); err != nil {
		a.fail("stäng av den inbyggda administratören: %v", err)
	}
}

// bitLocker lämnar återställningsnyckeln och slår sedan på krypteringen.
func (a *Agent) bitLocker(ctx context.Context, on bool) {
	m, ok := a.Sys.(BitLockerManager)
	if !on || !ok {
		return
	}
	vol, rec, err := m.BitLockerRecovery(ctx)
	if errors.Is(err, ErrNoTPM) {
		a.bitlockerStatus = "ingen TPM"
		return
	}
	if err != nil {
		a.bitlockerStatus = "fel"
		a.fail("BitLocker: %v", err)
		return
	}
	st := a.secretsState()
	sum := sha256.Sum256([]byte(rec))
	if hex.EncodeToString(sum[:]) != st.BitLocker {
		if err := a.escrow(ctx, klientapi.Escrow{Kind: klientapi.EscrowBitLocker, Name: vol, Secret: rec}); err != nil {
			a.bitlockerStatus = "fel"
			a.fail("BitLocker: lämna återställningsnyckeln: %v", err)
			return
		}
		st.BitLocker = hex.EncodeToString(sum[:])
		if err := a.saveSecretsState(st); err != nil {
			a.fail("BitLocker: %v", err)
			return
		}
		a.log().Info("BitLockers återställningsnyckel lämnad", "volym", vol)
	}
	status, err := m.EnableBitLocker(ctx)
	if err != nil {
		a.bitlockerStatus = "fel"
		a.fail("BitLocker: %v", err)
		return
	}
	a.bitlockerStatus = status
}

// newPassword ger ett slumpat lösenord med stora och små bokstäver, siffror
// och tecken, utan tecken som är lätta att förväxla.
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
	// Blanda så att klasserna inte alltid står först.
	for i := len(b) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		b[i], b[j.Int64()] = b[j.Int64()], b[i]
	}
	return string(b), nil
}

// SetLocalAdmin minns kontot på en simulerad dator.
func (s *Simulated) SetLocalAdmin(_ context.Context, name, password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	st.LocalAdmin = name + ":" + password
	return s.save(st)
}

// DisableBuiltinAdmin minns att den inbyggda administratören är avstängd.
func (s *Simulated) DisableBuiltinAdmin(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state()
	st.BuiltinDisabled = true
	return s.save(st)
}

// BitLockerRecovery ger en fast nyckel på en simulerad Windows-dator.
func (s *Simulated) BitLockerRecovery(context.Context) (string, string, error) {
	return "C:", "111111-222222-333333-444444-555555-666666-777777-888888", nil
}

// EnableBitLocker låtsas att disken är krypterad.
func (s *Simulated) EnableBitLocker(context.Context) (string, error) {
	return "krypterad", nil
}
