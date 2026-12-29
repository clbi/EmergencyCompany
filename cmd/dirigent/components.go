package main

import (
	"slices"
	"strings"
	"sync"

	"github.com/clbi/emergencycompany/internal/agentapi"
)

// A component's state after a look for updates.
const (
	compLooking = "looking"
	compCurrent = "current" // nothing newer
	compNew     = "new"     // a new version waits to be installed
	compFailed  = "failed"
)

// component is something that a look for updates looked at (ADR 0051).
type component struct {
	Name string `json:"name"`
	// Host is where it runs, empty for the conductor and our own programs.
	Host string `json:"host,omitempty"`
	// Parts are what comes with it: the services that run an image, or what
	// is in the release.
	Parts  []string `json:"parts,omitempty"`
	State  string   `json:"state"`
	Detail string   `json:"detail,omitempty"`
}

// components collects what a look finds while it goes on. A part that has not
// answered yet is shown as looking.
type components struct {
	mu sync.Mutex
	// release is our own programs and own the services that run on them.
	release component
	own     map[string]bool
	hosts   []string
	img     map[string][]component
	// sec has the conductor's own machine under the empty name, unless the host
	// agent on it answers for it.
	sec  map[string]component
	self bool
}

const (
	releaseName  = "EmergencyCompany's programs"
	imagesName   = "Container images"
	securityName = "Ubuntu's security updates"
)

func newComponents(hosts []string, self bool) *components {
	c := &components{hosts: hosts, self: self, own: map[string]bool{}, img: map[string][]component{}, sec: map[string]component{},
		release: component{Name: releaseName, State: compLooking}}
	for _, h := range hosts {
		c.img[h] = []component{{Name: imagesName, Host: h, State: compLooking}}
		c.sec[h] = component{Name: securityName, Host: h, State: compLooking}
	}
	if self {
		c.sec[""] = component{Name: securityName, State: compLooking}
	}
	return c
}

// programs records the look for a new release.
func (c *components) programs(current, available, kernel, errText string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case errText != "":
		c.release.State, c.release.Detail = compFailed, errText
	case available != "":
		c.release.State, c.release.Detail = compNew, available
		if kernel != "" {
			c.release.Detail += ", with the kernel " + kernel
		}
	default:
		c.release.State, c.release.Detail = compCurrent, current
	}
}

// images records what a host answered about its container images.
func (c *components) images(host string, res agentapi.PullResult, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []component
	for _, i := range res.Images {
		if i.Image == "" {
			for _, w := range i.Workloads {
				c.own[w] = true
			}
			continue
		}
		p := component{Name: i.Image, Host: host, Parts: i.Workloads, State: compCurrent}
		waiting := slices.ContainsFunc(i.Workloads, func(w string) bool { return slices.Contains(res.Pending, w) })
		switch {
		case i.Error != "":
			p.State, p.Detail = compFailed, i.Error
		case i.Changed || waiting:
			p.State = compNew
		}
		out = append(out, p)
	}
	if len(res.Images) == 0 {
		// The host did not answer, has an older host agent or runs nothing.
		p := component{Name: imagesName, Host: host, State: compCurrent}
		if err != nil {
			p.State, p.Detail = compFailed, err.Error()
		} else if len(res.Pending) > 0 {
			p.State, p.Parts = compNew, res.Pending
		}
		out = append(out, p)
	}
	c.img[host] = out
}

// security records how a machine's security updates went.
func (c *components) security(host string, s agentapi.UpdateStatus, err error) {
	p := component{Name: securityName, Host: host, State: compCurrent}
	switch {
	case err != nil:
		p.State, p.Detail = compFailed, err.Error()
	case s.UpgradeError != "":
		p.State, p.Detail = compFailed, s.UpgradeError
	case s.RebootRequired:
		p.State, p.Detail = compNew, "installed, the machine waits for a restart"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sec[host] = p
}

// list is all of them: our programs, the images by host and the machines.
func (c *components) list() []component {
	c.mu.Lock()
	defer c.mu.Unlock()
	rel := c.release
	rel.Parts = []string{"conductor", "host agent", "kernel"}
	own := make([]string, 0, len(c.own))
	for w := range c.own {
		own = append(own, w)
	}
	slices.SortFunc(own, strings.Compare)
	rel.Parts = append(rel.Parts, own...)
	out := []component{rel}
	for _, h := range c.hosts {
		out = append(out, c.img[h]...)
	}
	if c.self {
		out = append(out, c.sec[""])
	}
	for _, h := range c.hosts {
		out = append(out, c.sec[h])
	}
	return out
}
