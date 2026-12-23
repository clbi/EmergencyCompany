package main

// The Internet page (ADR 0031): tests the way out to the internet and says
// what to try when it does not work. The router host tests from its WAN card
// and outwards, already before the plan has asked which card it is. When the
// router and DNS are running the conductor also tests the way through them,
// which is the way the company's computers take.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/clbi/emergencycompany/internal/agentapi"
	"github.com/clbi/emergencycompany/internal/conductor"
	"github.com/clbi/emergencycompany/internal/hostnet"
	"github.com/clbi/emergencycompany/internal/httpjson"
	"github.com/clbi/emergencycompany/internal/nettest"
)

const (
	// internetTestTimeout is for the whole test, in which each check has
	// time limits of its own.
	internetTestTimeout = 90 * time.Second
	// internetAttemptTimeout is for each attempt from the conductor.
	internetAttemptTimeout = 5 * time.Second
	// fixDNS sets up the company's DNS again with the DNS servers the
	// provider gives now.
	fixDNS = "dns"
)

// lanProbe is how the conductor tests the way through the router. Tests replace it.
type lanProbe struct {
	lookup func(ctx context.Context, server, name string) ([]netip.Addr, error)
	dial   func(ctx context.Context, addr string) error
	routes func() []hostnet.Route
}

func newLANProbe() *lanProbe {
	return &lanProbe{
		lookup: nettest.Lookup,
		dial: func(ctx context.Context, addr string) error {
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp4", addr)
			if err == nil {
				_ = c.Close()
			}
			return err
		},
		routes: hostnet.Default.DefaultRoutes,
	}
}

// internet tries the public addresses at once. One that answers is enough.
func (p *lanProbe) internet(ctx context.Context) error {
	errc := make(chan error, len(nettest.PublicAddresses))
	ctx, cancel := context.WithTimeout(ctx, internetAttemptTimeout)
	defer cancel()
	for _, a := range nettest.PublicAddresses {
		go func() { errc <- p.dial(ctx, a) }()
	}
	var err error
	for range nettest.PublicAddresses {
		if err = <-errc; err == nil {
			return nil
		}
	}
	return err
}

type internetCard struct {
	Name  string `json:"name"`
	Label string `json:"label"`
}

// internetView is what can be tested.
type internetView struct {
	Host string `json:"host,omitempty"`
	// Cards are the cards that can go to the internet and WAN the one the plan
	// uses, or would suggest.
	Cards []internetCard `json:"cards"`
	WAN   string         `json:"wan,omitempty"`
	// Note says why nothing can be tested.
	Note string `json:"note,omitempty"`
}

// internetCheck is a check with the fix the conductor can make itself, if any.
type internetCheck struct {
	agentapi.InternetCheck
	Fix string `json:"fix,omitempty"`
}

type internetResult struct {
	Tested time.Time       `json:"tested"`
	WAN    string          `json:"wan"`
	Checks []internetCheck `json:"checks"`
}

func (env *Env) internetView(ctx context.Context) (internetView, error) {
	v := internetView{Cards: []internetCard{}}
	h, ok := env.Hosts.Primary()
	if !ok {
		v.Note = "The test runs on the host, from the network card that goes to the internet. Pair the host on the Plan page first."
		return v, nil
	}
	v.Host = h.Name
	c, err := env.Hosts.Client(h.Name)
	if err != nil {
		return v, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	info, err := c.Info(ctx)
	if err != nil {
		return v, fmt.Errorf("could not reach the host %s: %w. Check that it is on and connected to the same switch as the conductor", h.Name, err)
	}
	hostIP, _, _ := net.SplitHostPort(h.APIAddr)
	lan := hostPort(info.Interfaces, hostIP)
	if a := env.savedAnswer(conductor.QLAN); lan == "" && a != "" {
		lan = nameOf(a)
	}
	for _, i := range info.Interfaces {
		if i.Name != lan {
			v.Cards = append(v.Cards, internetCard{i.Name, interfaceLabel(i)})
		}
	}
	if len(v.Cards) == 0 {
		v.Note = fmt.Sprintf("The host %s only has the network card that goes to the company network. The router needs one more for the internet: plug in a USB network adapter and restart the host.", h.Name)
		return v, nil
	}
	_, v.WAN = guessPorts(info.Interfaces, hostIP)
	if a := env.savedAnswer(conductor.QWAN); a != "" {
		v.WAN = nameOf(a)
	}
	if !v.has(v.WAN) {
		v.WAN = v.Cards[0].Name
	}
	return v, nil
}

func (v internetView) has(card string) bool {
	return slices.ContainsFunc(v.Cards, func(c internetCard) bool { return c.Name == card })
}

// testInternet runs the test on the host, and from the conductor through the
// router when wan is the card the router uses.
func (env *Env) testInternet(ctx context.Context, p *lanProbe, host, wan string) (internetResult, error) {
	ctx, cancel := context.WithTimeout(ctx, internetTestTimeout)
	defer cancel()
	c, err := env.Hosts.Client(host)
	if err != nil {
		return internetResult{}, err
	}
	t, err := c.InternetTest(ctx, wan)
	if errors.Is(err, agentapi.ErrUnknownCall) {
		return internetResult{}, fmt.Errorf("%s: %w", host, err)
	}
	if err != nil {
		return internetResult{}, fmt.Errorf("the host %s could not run the test: %w", host, err)
	}
	res := internetResult{WAN: wan}
	for _, ch := range t.Checks {
		res.Checks = append(res.Checks, internetCheck{InternetCheck: ch})
	}
	if a := env.savedAnswer(conductor.QWAN); env.stepDone("router") && a != "" && nameOf(a) == wan {
		res.Checks = append(res.Checks, env.testRouter(ctx, p, c, t)...)
	}
	res.Tested = time.Now().UTC()
	return res, nil
}

// testRouter tests what the company's computers go through: the router's
// firewall and the company's DNS.
func (env *Env) testRouter(ctx context.Context, p *lanProbe, c *agentapi.Client, host agentapi.InternetTest) []internetCheck {
	good := func(id string) bool {
		return slices.ContainsFunc(host.Checks, func(ch agentapi.InternetCheck) bool {
			return ch.ID == id && (ch.State == agentapi.CheckOK || ch.State == agentapi.CheckWarning)
		})
	}
	const first = "the host has no contact with the internet itself, see above"
	service := func(name string) string {
		w, err := c.Get(ctx, name)
		switch {
		case err != nil:
			return err.Error()
		case w.State != agentapi.Running:
			return "it is " + string(w.State)
		}
		return ""
	}
	const restart = "Read the service's log on the Computers page. Restarting the host starts it again."

	fw := internetCheck{InternetCheck: agentapi.InternetCheck{ID: "router", Title: "Through our router", State: agentapi.CheckOK}}
	switch bad := service("brandvagg"); {
	case bad != "":
		fw.State, fw.Detail, fw.Help = agentapi.CheckFailed, "the firewall is not running: "+bad, []string{restart}
	case !good("internet"):
		fw.State, fw.Detail = agentapi.CheckSkipped, first
	case env.SameMachine != nil:
		// The conductor goes straight out and not through the router's forwarding.
		fw.State = agentapi.CheckSkipped
		fw.Detail = "the firewall is running, but the conductor is on the same machine and cannot test the way through it. Open a web page on a computer in the company network."
	default:
		env.testThroughRouter(ctx, p, &fw.InternetCheck)
	}
	out := []internetCheck{fw}
	if !env.stepDone("dns") {
		return out
	}

	d := internetCheck{InternetCheck: agentapi.InternetCheck{ID: "company-dns", Title: "The company's DNS", State: agentapi.CheckOK}}
	addr, err := conductor.PlanAddresses(env.savedAnswer(conductor.QSubnet))
	if err != nil {
		return out
	}
	router := addr.Router.String()
	bad := service("dns")
	if bad == "" && good("dns") {
		dctx, cancel := context.WithTimeout(ctx, 2*internetAttemptTimeout)
		_, err = p.lookup(dctx, router, nettest.LookupName)
		cancel()
	}
	switch {
	case bad != "":
		d.State, d.Detail, d.Help = agentapi.CheckFailed, "the DNS service is not running: "+bad, []string{restart}
	case !good("dns"):
		d.State, d.Detail = agentapi.CheckSkipped, first
	case err != nil:
		d.State, d.Fix = agentapi.CheckFailed, fixDNS
		d.Detail = fmt.Sprintf("%s does not find names on the internet: %v", router, err)
		d.Help = []string{"The company's DNS asks the DNS servers the internet provider gave when it was set up. If you have changed provider or router since then, set it up again with the button below. It takes a few seconds."}
	default:
		d.Detail = router + " finds names on the internet"
	}
	return append(out, d)
}

func (env *Env) testThroughRouter(ctx context.Context, p *lanProbe, ch *agentapi.InternetCheck) {
	routes := p.routes()
	if len(routes) == 0 {
		ch.State = agentapi.CheckWarning
		ch.Detail = "the conductor has no gateway, so it cannot reach the internet or test the way through the router"
		ch.Help = []string{"The company's computers get their gateway from the router and are not affected. Test with one of them.",
			"The conductor needs the router's address (.1) as gateway and DNS for Microsoft 365 and new versions. They are entered when it is installed."}
		return
	}
	err := p.internet(ctx)
	if err == nil {
		ch.Detail = "the conductor reaches the internet through the router, as the company's computers do"
		return
	}
	ch.State = agentapi.CheckFailed
	ch.Detail = fmt.Sprintf("the host reaches the internet but the conductor does not, through the gateway %s: %v", routes[0].Gateway, err)
	ch.Help = []string{"Look at the Deviations page: it shows whether the firewall on the router has been changed, and can put it right.",
		"Restart the service brandvagg by restarting the host, and test again.",
		"If the company's computers do reach the internet, the fault is only in the conductor's gateway, which should be the router's address (.1)."}
}

// internetAPI is the Internet page's API under /api/internet.
func (env *Env) internetAPI(p *lanProbe) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/internet", func(w http.ResponseWriter, r *http.Request) {
		v, err := env.internetView(r.Context())
		if err != nil {
			httpjson.Error(w, http.StatusBadGateway, err)
			return
		}
		httpjson.Write(w, http.StatusOK, v)
	})
	mux.HandleFunc("POST /api/internet", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			WAN string `json:"wan"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
			httpjson.Error(w, http.StatusBadRequest, errors.New("invalid request"))
			return
		}
		v, err := env.internetView(r.Context())
		if err != nil {
			httpjson.Error(w, http.StatusBadGateway, err)
			return
		}
		if v.Note != "" {
			httpjson.Error(w, http.StatusConflict, errors.New(v.Note))
			return
		}
		wan := strings.TrimSpace(body.WAN)
		if wan == "" {
			wan = v.WAN
		}
		// A card that has been unplugged since the page was opened is tested
		// anyway: the test says that it is gone.
		res, err := env.testInternet(r.Context(), p, v.Host, wan)
		if err != nil {
			httpjson.Error(w, http.StatusBadGateway, err)
			return
		}
		httpjson.Write(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /api/internet/dns", func(w http.ResponseWriter, _ *http.Request) {
		if !env.stepDone("dns") {
			httpjson.Error(w, http.StatusConflict, errors.New("the DNS step is not done; see the Plan page"))
			return
		}
		if err := env.rerun([]string{"dns"}); err != nil {
			httpjson.Error(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	return mux
}
