package conductor

import (
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// TrustedCA is the CA a service gets as ca.crt.
type TrustedCA int

const (
	// CompanyCA is the company's CA from the PKI step.
	CompanyCA TrustedCA = iota
	// HostsCA is the conductor's own CA, which issued the hosts' and the
	// conductor's certificates.
	HostsCA
	// NoCA gives the service no ca.crt.
	NoCA
)

// Service declares a company service that the conductor deploys under its
// own name in the company's domain: which workload runs it, which
// certificate it gets and how the conductor knows it is up. The conductor's
// service deployment issues the certificate, adds tls.crt, tls.key and
// ca.crt to the workload, starts it, checks that it keeps running and waits
// for Health.
type Service struct {
	// Name is the service's name in the domain. The certificate is issued for
	// it and, when the service has its own address, for that address too.
	Name ServiceName
	// What is the service's name for the technician, in errors.
	What string
	// Workload is what runs the service, without the TLS files.
	Workload agentapi.Workload
	// CertName is the certificate's name among the conductor's secrets.
	// Empty means the workload's name.
	CertName string
	// CA is the CA the service trusts.
	CA TrustedCA
	// Health is a path on https://<Name> that answers 200 OK when the
	// service is up, for example /healthz. Empty means no check.
	Health string
	// HealthWait is how long to wait for Health. Zero means a minute.
	HealthWait time.Duration
}

// CertNames are the names the service's certificate is issued for.
func (sv Service) CertNames(s *Site) []string {
	names := []string{s.Name(sv.Name)}
	if old, ok := OldNames[sv.Name]; ok {
		names = append(names, s.Name(old))
	}
	if a, ok := s.Addr.Services[sv.Name]; ok {
		names = append(names, a.String())
	}
	return names
}

// URL is the service's address over HTTPS.
func (sv Service) URL(s *Site) string { return "https://" + s.Name(sv.Name) }
