// Command ec-svc innehåller alla EmergencyCompanys egna tjänster. Kör
// `ec-svc <tjänst>`; värdagenten startar den i en container (se ADR 0005).
package main

import (
	"github.com/clbi/emergencycompany/internal/services/backuplager"
	"github.com/clbi/emergencycompany/internal/services/cccp"
	"github.com/clbi/emergencycompany/internal/services/dhcp"
	"github.com/clbi/emergencycompany/internal/services/dns"
	"github.com/clbi/emergencycompany/internal/services/filserver"
	"github.com/clbi/emergencycompany/internal/services/firewall"
	"github.com/clbi/emergencycompany/internal/services/gitserver"
	"github.com/clbi/emergencycompany/internal/services/idp"
	"github.com/clbi/emergencycompany/internal/services/klient"
	"github.com/clbi/emergencycompany/internal/services/ldap"
	"github.com/clbi/emergencycompany/internal/services/ntp"
	"github.com/clbi/emergencycompany/internal/services/pki"
	"github.com/clbi/emergencycompany/internal/services/radius"
	"github.com/clbi/emergencycompany/internal/services/sambaad"
	"github.com/clbi/emergencycompany/internal/services/socd"
	"github.com/clbi/emergencycompany/internal/services/vault"
	"github.com/clbi/emergencycompany/internal/services/vpn"
	"github.com/clbi/emergencycompany/internal/services/windeploy"
	"github.com/clbi/emergencycompany/internal/svc"
)

// services är alla inbyggda tjänster. Nya tjänster läggs till här.
var services = []svc.Service{
	backuplager.Service,
	cccp.Service,
	dhcp.Service,
	dns.Service,
	filserver.Service,
	firewall.Service,
	gitserver.Service,
	idp.Service,
	klient.Service,
	ldap.Service,
	ntp.Service,
	pki.Service,
	radius.Service,
	sambaad.Service,
	socd.Service,
	vault.Service,
	vpn.Service,
	windeploy.Service,
}

func main() {
	svc.Main(services)
}
