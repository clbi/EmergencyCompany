package main

// What is left to configure once the plan's steps are done: the things a
// person has to do by hand, such as setting up the access points or preparing
// the backup disks. The conductor ticks off what it can see for itself; the
// rest the technician marks as done. Shown on the Plan page.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/services/clientmgmt"
	"github.com/clbi/emergencycompany/internal/services/ldap"
)

const (
	// remainingFile is what the technician has marked as done.
	remainingFile = "remaining.json"
	// wantedBackupDisks is how many backup disks take turns (ADR 0014).
	wantedBackupDisks = 2
	// remainingTimeout limits the questions to the hosts and services, so that
	// one that is switched off does not hold up the list.
	remainingTimeout = 5 * time.Second
)

// remainingLink is where an item is done.
type remainingLink struct {
	Text string `json:"text"`
	URL  string `json:"url"`
}

// remainingItem is something left to configure.
type remainingItem struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Help  string `json:"help"`
	// Status is what the conductor sees right now, for example "1 of 2 disks prepared".
	Status string          `json:"status,omitempty"`
	Links  []remainingLink `json:"links,omitempty"`
	// Detected means that the conductor notices by itself when the item is done.
	Detected bool `json:"detected"`
	Done     bool `json:"done"`
	// Marked means that the technician marked it, and can undo that.
	Marked bool `json:"marked"`
}

// remainingMarks is what the technician has marked, by item ID.
type remainingMarks struct {
	path string
	mu   sync.Mutex
}

func (m *remainingMarks) load() (map[string]time.Time, error) {
	out := map[string]time.Time{}
	b, err := os.ReadFile(m.path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	return out, json.Unmarshal(b, &out)
}

func (m *remainingMarks) get() (map[string]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.load()
}

func (m *remainingMarks) set(id string, done bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	marks, err := m.load()
	if err != nil {
		return err
	}
	if done {
		marks[id] = time.Now().UTC()
	} else {
		delete(marks, id)
	}
	if err := writeJSONFile(m.path+".tmp", marks); err != nil {
		return err
	}
	return os.Rename(m.path+".tmp", m.path)
}

// remaining lists what is left to configure, the most important first. An
// item is included once the step it follows from is done.
func (env *Env) remaining(ctx context.Context) []remainingItem {
	answers := env.answers()
	// The names and addresses come from the answers, so that the list also
	// works when a host does not respond.
	s := &conductor.Site{Domain: strings.ToLower(strings.TrimSpace(answers[conductor.QDomain]))}
	var err error
	if s.Addr, err = conductor.PlanAddresses(answers[conductor.QSubnet]); s.Domain == "" || err != nil {
		return []remainingItem{}
	}
	web := func(text string, svc conductor.ServiceName) remainingLink {
		return remainingLink{text, "https://" + s.Name(svc)}
	}
	vault := web("The vault", conductor.SvcVault)
	environment := remainingLink{"Environment", "miljo.html"}

	ctx, cancel := context.WithTimeout(ctx, remainingTimeout)
	defer cancel()
	var wg sync.WaitGroup
	var people, vpn, computers []remainingItem
	wg.Add(3)
	go func() { defer wg.Done(); people = env.remainingPeople(ctx, web("Sign-in service", conductor.SvcID)) }()
	go func() { defer wg.Done(); vpn = env.remainingVPN(ctx, answers["vpn.address"], environment) }()
	go func() { defer wg.Done(); computers = env.remainingComputers(ctx) }()
	wg.Wait()

	out := append([]remainingItem{}, people...)
	if env.stepDone("chatt") {
		out = append(out, remainingItem{ID: "chat-admin", Title: "Sign in to the chat before anyone else",
			Help:  "Whoever signs in to the chat first becomes its administrator and creates the company's team.",
			Links: []remainingLink{web("The chat", conductor.SvcChat)}})
	}
	if env.stepDone("intranet") {
		out = append(out, remainingItem{ID: "intranet-chat-team", Title: "Tell the intranet the name of the chat team",
			Help: "Sign in to the intranet as an administrator and enter the team under Settings. The contact list then links straight to a chat with each person. " +
				"Fill in phone numbers and roles on the Users page.",
			Links: []remainingLink{web("The intranet", conductor.SvcIntranet), {"Users", "users.html"}}})
	}
	if env.stepDone("backuplager") {
		n := len(env.preparedBackupDisks())
		out = append(out, remainingItem{ID: "backup-disks", Title: "Prepare two backup disks",
			Help: "Nothing is backed up until a backup disk is plugged in to the backup host. Two disks take turns: " +
				"one sits in the host and the other is kept off site. Swap them every week.",
			Status: fmt.Sprintf("%d of %d disks prepared", min(n, wantedBackupDisks), wantedBackupDisks),
			Links:  []remainingLink{{"Backup", "backup.html"}}, Detected: true, Done: n >= wantedBackupDisks})
	}
	out = append(out, vpn...)
	out = append(out, env.remainingMail(ctx, s)...)
	if env.M365 != nil && env.M365.Store != nil {
		out = append(out, env.remainingM365(answers, environment)...)
	}
	if ssid := strings.TrimSpace(answers["wifi.ssid"]); env.stepDone("macochlinux") && ssid != "" && ssid != noWifi {
		out = append(out, remainingItem{ID: "wifi", Title: "Set up the Wi-Fi access points",
			Help: fmt.Sprintf("Broadcast the network %q with WPA2/WPA3-Enterprise and the RADIUS server %s, port 1812. The secret is in the vault under \"RADIUS for the Wi-Fi access points\".",
				ssid, s.Addr.Router),
			Links: []remainingLink{vault}})
	}
	out = append(out, computers...)
	if env.stepDone("pki") {
		it := remainingItem{ID: "company-ca", Title: "Install the company CA on phones and other devices",
			Help: "Without it they get certificate warnings on the company's pages. Computers in client management get it by themselves. " +
				"A phone profile from the Users page has it, together with the Wi-Fi and the VPN.",
			Links: []remainingLink{{"Users", "users.html"}, {"Download the certificate", "foretags-ca.crt"}}}
		if env.stepDone("klienthantering") {
			start := "http://" + s.Name(conductor.SvcClients)
			it.Help += " On the company network, users can open " + start + " on their own devices and follow the steps there."
			it.Links = append(it.Links, remainingLink{"Page for own devices", start})
		}
		if b, _, err := env.companyCA(); err == nil {
			if sum, err := clientmgmt.CAFingerprint(b); err == nil {
				it.Status = "SHA-256 fingerprint: " + sum
			}
		}
		out = append(out, it)
	}
	if env.stepDone("windowsmedia") {
		out = append(out, remainingWindows(answers, environment)...)
	}
	if env.stepDone("socd") {
		out = append(out, remainingItem{ID: "socd-passkey", Title: "Add a passkey in socd (logs and alerts)",
			Help: fmt.Sprintf("Sign in once with the password in the vault, under \"socd (logs and alerts)\", and add a passkey under Passkeys. Switches and access points can send their logs to %s, port 514 (UDP).",
				s.Svc(conductor.SvcSOC)),
			Links: []remainingLink{web("socd", conductor.SvcSOC), vault}})
	}
	if b := env.Export.get(); b != nil {
		_, internal := exportDNS(b, s.Domain)
		status := ""
		if len(internal) > 0 {
			status = fmt.Sprintf("%d internal DNS name(s) pointed to the old network", len(internal))
		}
		out = append(out, remainingItem{ID: "export-package", Title: "Go through what the export package could not bring along",
			Help:   "Internal DNS names, printers with fixed addresses and business-critical programs have to be set up by hand in the new network.",
			Status: status, Links: []remainingLink{{"Export package", "exportpaket.html"}, environment}})
	}
	return out
}

// remainingPeople is the administrators and the users in the directory.
func (env *Env) remainingPeople(ctx context.Context, signIn remainingLink) []remainingItem {
	if !env.stepDone("ldap") || !env.stepDone("idp") {
		return nil
	}
	page := remainingLink{"Users", "users.html"}
	admins := remainingItem{ID: "admins", Title: "Choose the administrators",
		Help: fmt.Sprintf("Add yourself and the company's IT manager to the group %s, then sign in and create a passkey each. "+
			"Members can use the conductor and see the services' passwords in the vault.", conductor.AdminGroup),
		Links: []remainingLink{page, signIn}, Detected: true}
	users := remainingItem{ID: "users", Title: "Add the company's users",
		Help:  "Add them one by one or import a CSV file, and hand over the initial passwords in person.",
		Links: []remainingLink{page}, Detected: true}
	us, gs, err := env.directoryContents(ctx)
	if err != nil {
		admins.Status = "could not check: " + err.Error()
		users.Status = admins.Status
		return []remainingItem{admins, users}
	}
	var members []string
	for _, g := range gs {
		if g.CN == conductor.AdminGroup {
			members = g.Members
		}
	}
	nAdmins, nUsers := 0, 0
	for _, u := range us {
		switch {
		case u.Disabled:
		case slices.Contains(members, u.UID):
			nAdmins++
		default:
			nUsers++
		}
	}
	admins.Status, admins.Done = fmt.Sprintf("%d administrator(s)", nAdmins), nAdmins > 0
	users.Status, users.Done = fmt.Sprintf("%d user(s) besides the administrators", nUsers), nUsers > 0
	return []remainingItem{admins, users}
}

func (env *Env) directoryContents(ctx context.Context) ([]ldap.User, []ldap.Group, error) {
	d, err := env.Directory.Directory()
	if err != nil {
		return nil, nil, err
	}
	us, err := d.Users(ctx)
	if err != nil {
		return nil, nil, err
	}
	gs, err := d.Groups(ctx)
	return us, gs, err
}

// remainingVPN says what is needed for the VPN to be reached from the
// internet, or nothing if the router itself has the public address.
func (env *Env) remainingVPN(ctx context.Context, endpoint string, environment remainingLink) []remainingItem {
	if !env.stepDone("vpn") {
		return nil
	}
	wan := ""
	if s, err := env.savedSite(ctx, true); err == nil {
		wan = wanAddress(s)
	}
	return vpnItems(endpoint, wan, environment)
}

func vpnItems(endpoint, wan string, environment remainingLink) []remainingItem {
	endpoint = strings.TrimSpace(endpoint)
	port := fmt.Sprint(vpnPort)
	if h, p, err := net.SplitHostPort(endpoint); err == nil {
		endpoint, port = h, p
	}
	it := remainingItem{ID: "vpn-reachable", Title: "Make the VPN reachable from the internet"}
	addr, addrErr := netip.ParseAddr(endpoint)
	if addrErr == nil && !publicAddr(addr) {
		it.Help = fmt.Sprintf("The VPN address %s is private, so computers and phones outside the office cannot reach it. "+
			"Change vpn.address in company.yaml to the company's public address or a name that points to it.", endpoint)
		it.Links = []remainingLink{environment}
		// Marking this one must not hide the port forwarding once the address is changed.
		it.ID = "vpn-address"
		return []remainingItem{it}
	}
	var todo []string
	if addrErr != nil {
		todo = append(todo, fmt.Sprintf("Check at the public DNS provider that %s points to the company's public address.", endpoint))
	}
	wanAddr, err := netip.ParseAddr(wan)
	switch {
	case err != nil:
		it.Status = "could not check the router's address on the internet side"
		todo = append(todo, fmt.Sprintf("If the router sits behind the internet provider's router, forward UDP %s there to UDP %d on our router.", port, vpnPort))
	case !publicAddr(wanAddr):
		todo = append(todo, fmt.Sprintf("Our router has the private address %s on the internet side. Forward UDP %s in the internet provider's router to %s, UDP %d.", wan, port, wan, vpnPort))
	case addrErr == nil && addr != wanAddr:
		todo = append(todo, fmt.Sprintf("The VPN address is %s but the router has %s on the internet side. Check that UDP %s reaches the router.", endpoint, wan, port))
	}
	if len(todo) == 0 {
		return nil
	}
	it.Help = strings.Join(append(todo, "Test it with a phone on the mobile network."), " ")
	return []remainingItem{it}
}

// carrierNAT is the address range internet providers use for shared
// addresses (RFC 6598), which cannot be reached from the internet.
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func publicAddr(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !carrierNAT.Contains(a)
}

func (env *Env) remainingM365(answers map[string]string, environment remainingLink) []remainingItem {
	st := env.M365.Store.Get()
	if !st.Enabled {
		return nil
	}
	page := remainingLink{"Microsoft 365", "m365.html"}
	var out []remainingItem
	if env.stepDone("m365doman") && answers["m365.dnsrecords"] == m365tenant.DNSLater {
		out = append(out, remainingItem{ID: "m365-dns", Title: "Add Microsoft's DNS records at the DNS provider",
			Help:  "Email does not arrive until the records are in the domain's public DNS. Old MX and SPF records must be replaced.",
			Links: []remainingLink{page}})
	}
	if env.stepDone("m365anvandare") {
		if st.SKU == "" {
			out = append(out, remainingItem{ID: "m365-licence", Title: "Give the users a Microsoft 365 licence",
				Help:  "The users have accounts but no email or Teams. Buy licences in the tenant and set m365.license in company.yaml.",
				Links: []remainingLink{environment}, Detected: true})
		}
		if !st.Passkey {
			out = append(out, remainingItem{ID: "m365-passwords", Title: "Hand over the initial passwords for Microsoft 365",
				Help:  "The passwords can be printed from the Microsoft 365 page. Hand them over in person.",
				Links: []remainingLink{page}})
		}
	}
	return out
}

// remainingComputers is the computers in client management. The conductor
// does not know how many the company has, so the technician says when all are there.
func (env *Env) remainingComputers(ctx context.Context) []remainingItem {
	if !env.stepDone("klienthantering") {
		return nil
	}
	it := remainingItem{ID: "computers", Title: "Connect the company's computers",
		Help: "Choose the programs for the Windows computers, install Windows over the network or with a USB stick, and connect Mac and Linux computers with the command in the step \"Mac and Linux: connection\". " +
			"Turn Secure Boot on again in the computers where it was turned off for the installation.",
		Links: []remainingLink{{"Computers", "datorer.html"}}}
	if cs, err := env.clients(ctx); err != nil {
		it.Status = "could not check: " + err.Error()
	} else {
		it.Status = fmt.Sprintf("%d computer(s) connected so far", len(cs))
	}
	return []remainingItem{it}
}

func remainingWindows(answers map[string]string, environment remainingLink) []remainingItem {
	switch {
	case answers["windows.download"] == dlSkip, strings.TrimSpace(answers["windows.media"]) == skipMedia:
		return []remainingItem{{ID: "windows-media", Title: "Add the Windows media if Windows computers are to be installed",
			Help:  "It was skipped, so Windows cannot be installed over the network or as VMs yet. Set windows.download in company.yaml to one of the downloads.",
			Links: []remainingLink{environment}}}
	case answers["windows.download"] == dlEval:
		return []remainingItem{{ID: "windows-evaluation", Title: "Replace the evaluation version of Windows",
			Help: "Windows 11 Enterprise Evaluation stops working 90 days after installation. Switch the computers to licensed Windows before then."}}
	case answers["windows.download"] != "":
		return []remainingItem{{ID: "windows-licence", Title: "Activate Windows",
			Help: "Each installed Windows computer, also a VM, needs a licence to be activated."}}
	}
	return nil
}

// remainingAPI is the list's API under /api/remaining.
func (env *Env) remainingAPI() http.Handler {
	marks := &remainingMarks{path: filepath.Join(env.StateDir, remainingFile)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/remaining", func(w http.ResponseWriter, r *http.Request) {
		marked, err := marks.get()
		if err != nil {
			httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		items := env.remaining(r.Context())
		for i := range items {
			if _, ok := marked[items[i].ID]; ok && !items[i].Done {
				items[i].Done, items[i].Marked = true, true
			}
		}
		httpjson.Write(w, http.StatusOK, items)
	})
	mux.HandleFunc("PUT /api/remaining/{id}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Done bool `json:"done"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil {
			httpjson.Write(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
			return
		}
		id := r.PathValue("id")
		if !slices.ContainsFunc(env.remaining(r.Context()), func(it remainingItem) bool { return it.ID == id }) {
			httpjson.Write(w, http.StatusNotFound, map[string]string{"error": "it is no longer in the list"})
			return
		}
		if err := marks.set(id, body.Done); err != nil {
			httpjson.Write(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
