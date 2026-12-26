// Command ec-svc contains all of EmergencyCompany's own services. Run
// `ec-svc <service>`; the host agent starts it in a container (see ADR 0005).
package main

import (
	"github.com/clbi/emergencycompany/internal/services/addresses"
	"github.com/clbi/emergencycompany/internal/services/appproxy"
	"github.com/clbi/emergencycompany/internal/services/backupstore"
	"github.com/clbi/emergencycompany/internal/services/cccp"
	"github.com/clbi/emergencycompany/internal/services/chat"
	"github.com/clbi/emergencycompany/internal/services/clientmgmt"
	"github.com/clbi/emergencycompany/internal/services/dhcp"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/fileserver"
	"github.com/clbi/emergencycompany/internal/services/firewall"
	"github.com/clbi/emergencycompany/internal/services/gitserver"
	"github.com/clbi/emergencycompany/internal/services/idp"
	"github.com/clbi/emergencycompany/internal/services/intake"
	"github.com/clbi/emergencycompany/internal/services/intranet"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/services/mail"
	"github.com/clbi/emergencycompany/internal/services/ntp"
	"github.com/clbi/emergencycompany/internal/services/pki"
	"github.com/clbi/emergencycompany/internal/services/radius"
	"github.com/clbi/emergencycompany/internal/services/sambaad"
	"github.com/clbi/emergencycompany/internal/services/socd"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/services/vpn"
	"github.com/clbi/emergencycompany/internal/services/waf"
	"github.com/clbi/emergencycompany/internal/services/windeploy"
	"github.com/clbi/emergencycompany/internal/svc"
)

// services are all built-in services. New services are added here.
var services = []svc.Service{
	addresses.Service,
	appproxy.Service,
	backupstore.Service,
	cccp.Service,
	chat.Service,
	dhcp.Service,
	dns.Service,
	fileserver.Service,
	firewall.Service,
	gitserver.Service,
	idp.Service,
	intranet.Service,
	intake.Service,
	clientmgmt.Service,
	ldap.Service,
	mail.Service,
	ntp.Service,
	pki.Service,
	radius.Service,
	sambaad.Service,
	socd.Service,
	vault.Service,
	vpn.Service,
	waf.Service,
	windeploy.Service,
}

func main() {
	svc.Main(services)
}
