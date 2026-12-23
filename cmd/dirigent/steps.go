package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/backupstatus"
	"github.com/clbi/emergencycompany/internal/cccpscan"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/conductor/m365tenant"
	"github.com/clbi/emergencycompany/internal/conductor/phoneprofile"
	"github.com/clbi/emergencycompany/internal/hosts"
	"github.com/clbi/emergencycompany/internal/logging"
	"github.com/clbi/emergencycompany/internal/pairing"
	"github.com/clbi/emergencycompany/internal/plan"
)

// Env is what the steps need from the conductor.
type Env struct {
	Hosts     *hosts.Registry
	Discovery *pairing.Discovery
	Directory *directory
	Secrets   *secretStore
	StateDir  string
	// GUIURLs gives the addresses the conductor's GUI is reached on, for OIDC returns.
	GUIURLs func() []string
	// Images overrides default images, for example "mattermost".
	Images map[string]string
	// Logs is the conductor's own log export; the socd step connects it.
	Logs *logging.Exporter
	// M365 is the Microsoft 365 option.
	M365 *m365tenant.Capability
	// Phones makes and sends phone profiles (ADR 0025).
	Phones *phoneprofile.Capability
	// Mail checks the DNS records of the company's own mail (ADR 0032).
	Mail *mailChecker
	// Export is the read-in export package from ec-export, if any.
	Export *exportStore
	// Documents are the crisis documents, some of them for the intranet (ADR 0028).
	Documents *documents
	// Log is the conductor's log. Nil in tests.
	Log *slog.Logger
	// Plan is the plan, for the GUI's pages and the background jobs outside
	// it: saved answers, done steps and reruns. Set when the plan has been created.
	Plan planView
	// hostNotes is what has happened with hosts paired from the Computers page.
	hostNotes hostNotes
	// SameMachine is set when the conductor runs on the same machine as the
	// host (ADR 0023). Nil otherwise.
	SameMachine *sameMachine
	// LocalAddrs gives the conductor's own addresses in the company network. Nil
	// in tests means the conductor's address is not checked.
	LocalAddrs func() []netip.Prefix
	// Backup is the backup's state: the backup step and the scheduling fill it
	// in, the Backup page shows it and it raises alerts via socd (ADR 0014).
	Backup *backupstatus.Store
	// CCCP is the conductor's own CCCP audit (ADR 0017), or nil.
	CCCP *cccpscan.Runner
	// Restart restarts the conductor (after the state has been read back from
	// backup). Empty means nothing happens.
	Restart func()
	// LocalUpdates gives the conductor's own security updates (ADR 0021).
	// Nil in tests.
	LocalUpdates func() agentapi.UpdateStatus
	// Programs are new versions of our programs from the release (ADR 0021).
	Programs *programUpdates
	// Updates is the choice of when they are installed (ADR 0033). Nil in tests.
	Updates *updater
	// Env is the company description in the environment repo (ADR 0022). Nil in tests.
	Env *envStore
	// restoring is the backup disk served to the hosts while the whole company
	// is restored.
	restoring restorer
	// backups takes the nightly backup; a moved service is backed up with it (ADR 0024).
	backups *backupRunner
}

// Steps returnerar dirigentens plan.
func Steps(env *Env) []plan.Step {
	steps := append([]plan.Step{
		{
			ID:    "start",
			Title: "New start or restore",
			Run:   env.startStep,
		},
		{
			ID:        "foretag",
			Title:     "Company details",
			DependsOn: []string{"start"},
			Run: func(ctx context.Context, sc *plan.StepContext) error {
				if _, err := sc.Ask(ctx, plan.Question{
					ID:     conductor.QCompanyName,
					Prompt: "What is the company called?",
					Validate: func(s string) error {
						if strings.TrimSpace(s) == "" {
							return fmt.Errorf("the name must not be empty")
						}
						return nil
					},
				}); err != nil {
					return err
				}
				_, err := sc.Ask(ctx, plan.Question{
					ID:       conductor.QDomain,
					Prompt:   "Which domain name should the new environment use?",
					Help:     "For example example.com. Used for email, sign-in and internal names.",
					Validate: validDomain,
				})
				return err
			},
		},
		{
			ID:        "vard",
			Title:     "Pair host",
			DependsOn: []string{"foretag"},
			Run:       env.pairHost,
		},
		{
			// The network is asked after the pairing so the suggestion and the check can
			// start from the addresses the conductor and the host got at installation.
			ID:        "natverk",
			Title:     "Network plan",
			DependsOn: []string{"vard"},
			Run:       env.network,
		},
		{
			ID:        "router",
			Title:     "Firewall and router",
			DependsOn: []string{"natverk"},
			Reads:     []string{"firewall"},
			Run:       env.router,
		},
		{
			ID:        "dns",
			Title:     "DNS",
			DependsOn: []string{"router"},
			Reads:     []string{"dns", "apps"},
			Run:       env.dns,
		},
		{
			ID:        "ntp",
			Title:     "Time server (NTP)",
			DependsOn: []string{"router"},
			Run:       env.ntp,
		},
		{
			ID:        "ldap",
			Title:     "User directory (LDAP)",
			DependsOn: []string{"router"},
			Run:       env.ldap,
		},
		{
			// The directory's users and groups follow company.yaml (ADR 0022).
			ID:        "anvandare",
			Title:     "Directory users and groups",
			DependsOn: []string{"ldap"},
			Reads:     []string{"users", "groups"},
			Run:       env.applyUsers,
		},
		{
			ID:        "dhcp",
			Title:     "DHCP",
			DependsOn: []string{"dns", "ntp"},
			Run:       env.dhcp,
		},
		{
			ID:        "klart",
			Title:     "The network is ready",
			DependsOn: []string{"dhcp", "ldap"},
			Run:       env.summary,
		},
	}, append(append(append(append(phase3Steps(env), env.M365.Steps()...), fileServerSteps(env)...), backupSteps(env)...), append(append(append(appsSteps(env), wafSteps(env)...), intakeSteps(env)...), mailSteps(env)...)...)...)
	return addPlacementReads(withWindows(env, steps))
}

// network asks for the new environment's IP network. The suggestion is the
// network the conductor was installed in, and the answer must contain both the conductor and the host.
func (env *Env) network(ctx context.Context, sc *plan.StepContext) error {
	dirigent, hostsAt := env.installedAddrs()
	subnet, err := sc.Ask(ctx, plan.Question{
		ID:     conductor.QSubnet,
		Prompt: "Which IP network should the new environment use?",
		Help: "The suggestion is the network in which the conductor and the host got their addresses during installation; the network must contain them. " +
			"The router gets the first address (.1), the services .10–.25 and DHCP hands out .100–.249.",
		Default: suggestSubnet(dirigent, hostsAt),
		Validate: func(v string) error {
			// Reread the addresses: a host may have been paired since the question was asked.
			d, h := env.installedAddrs()
			return checkSubnet(v, d, h)
		},
	})
	if err != nil {
		return err
	}
	// The answer may be from company.yaml, or the machines may have got other
	// addresses since it was given (ADR 0036).
	dirigent, hostsAt = env.installedAddrs()
	if err := checkSubnet(subnet, dirigent, hostsAt); err != nil {
		return err
	}
	sc.Progress(1, "the network plan is saved")
	return nil
}

// withWindows adds the Windows steps and the steps for Mac and Linux. If the
// file server exists it manages the shares, otherwise Samba AD does.
func withWindows(env *Env, steps []plan.Step) []plan.Step {
	fileServer := false
	for _, st := range steps {
		fileServer = fileServer || st.ID == "filserver"
	}
	steps = append(steps, windowsSteps(env, fileServer)...)
	return append(steps, unixSteps(env, fileServer)...)
}

func validDomain(s string) error {
	s = strings.TrimSpace(strings.ToLower(s))
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return fmt.Errorf("enter a fully qualified domain name, for example example.com")
	}
	for _, p := range parts {
		if p == "" || len(p) > 63 || strings.HasPrefix(p, "-") || strings.HasSuffix(p, "-") {
			return fmt.Errorf("invalid domain name")
		}
		for _, r := range p {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return fmt.Errorf("the domain name may only contain a–z, 0–9 and hyphens")
			}
		}
	}
	return nil
}
