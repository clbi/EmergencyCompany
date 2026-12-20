package filserver

import (
	"encoding/json"
	"log/slog"
	"regexp"
	"strings"
)

// auditLine gör om en rad från smbd till en strukturerad logghändelse, så
// att socd kan larma på den (ADR 0009 och 0011). Inloggningar kommer som
// JSON (auth_json_audit) och filändringar från full_audit som
// "användare|klient|utdelning|åtgärd|ok|sökväg[|ny sökväg]".
func auditLine(log *slog.Logger, line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	if strings.HasPrefix(line, "{") && strings.Contains(line, `"Authentication"`) {
		if authLine(log, line) {
			return
		}
	}
	if f := strings.Split(line, "|"); len(f) >= 5 && (f[4] == "ok" || strings.HasPrefix(f[4], "fail")) {
		fileLine(log, f)
		return
	}
	if m := deniedRE.FindStringSubmatch(line); m != nil {
		log.Warn("nekad åtkomst till utdelning", "uid", strings.ToLower(m[1]), "utdelning", m[2])
		return
	}
	log.Debug(line, "källa", "smbd")
}

// deniedRE känner igen när valid users nekar en användare.
var deniedRE = regexp.MustCompile(`user '([^']+)' \(from session setup\) not permitted to access this share \(([^)]+)\)`)

func authLine(log *slog.Logger, line string) bool {
	var ev struct {
		Type string `json:"type"`
		Auth struct {
			Status        string `json:"status"`
			RemoteAddress string `json:"remoteAddress"`
			ClientDomain  string `json:"clientDomain"`
			ClientAccount string `json:"clientAccount"`
			Workstation   string `json:"workstation"`
			PasswordType  string `json:"passwordType"`
			Service       string `json:"serviceDescription"`
		} `json:"Authentication"`
	}
	if json.Unmarshal([]byte(line), &ev) != nil || ev.Type != "Authentication" {
		return false
	}
	a := ev.Auth
	// Anonyma förfrågningar (till exempel när Windows letar utdelningar)
	// är inte inloggningsförsök.
	if a.ClientAccount == "" {
		return true
	}
	attrs := []any{"uid", strings.ToLower(a.ClientAccount), "klient", clientIP(a.RemoteAddress),
		"domän", a.ClientDomain, "dator", a.Workstation, "metod", a.PasswordType}
	if a.Status == "NT_STATUS_OK" {
		log.Info("inloggning", attrs...)
		return true
	}
	log.Warn("misslyckad inloggning", append(attrs, "orsak", a.Status)...)
	return true
}

// clientIP gör "ipv4:10.20.0.100:51234" till "10.20.0.100".
func clientIP(s string) string {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "ipv4:"), "ipv6:")
	if i := strings.LastIndex(s, ":"); i > 0 {
		return s[:i]
	}
	return s
}

func fileLine(log *slog.Logger, f []string) {
	user, client, share, op, ok := f[0], f[1], f[2], f[3], f[4] == "ok"
	attrs := []any{"uid", user, "klient", client, "utdelning", share}
	path := ""
	if len(f) > 5 {
		path = f[5]
	}
	switch {
	case op == "connect" && (share == "IPC_" || share == "IPC$"):
		// Varje anslutning börjar med IPC$; den säger inget.
	case op == "connect" && ok:
		log.Info("ansluten till utdelning", attrs...)
	case op == "connect":
		log.Warn("nekad åtkomst till utdelning", attrs...)
	case op == "unlinkat" && ok:
		log.Info("fil borttagen", append(attrs, "sökväg", path)...)
	case op == "renameat" && ok:
		to := ""
		if len(f) > 6 {
			to = f[6]
		}
		log.Info("fil omdöpt", append(attrs, "sökväg", path, "ny_sökväg", to)...)
	case op == "mkdirat" && ok:
		log.Info("mapp skapad", append(attrs, "sökväg", path)...)
	default:
		log.Debug("filåtgärd", append(attrs, "åtgärd", op, "ok", ok, "sökväg", path)...)
	}
}
