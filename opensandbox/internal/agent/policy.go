package agent

import (
	"fmt"
	"net/netip"
	"strings"

	osb "github.com/alibaba/OpenSandbox/sdks/sandbox/go"
	"github.com/luminyra/isle"
)

// Port is where the agent listens, which runs commands as root. The network
// sidecar has the other two: its API, and its proxy.
const Port, SidecarPort, sidecarProxyPort = 44772, 18080, 18081

// Own reports a port that OpenSandbox uses itself.
func Own(port int) bool {
	return port == Port || port == SidecarPort || port == sidecarProxyPort
}

// Policy returns e as OpenSandbox writes it, or nil.
func Policy(e *isle.Egress) *osb.NetworkPolicy {
	if e == nil {
		return nil
	}
	n := &osb.NetworkPolicy{DefaultAction: "deny", Egress: []osb.NetworkRule{}}
	if e.Public {
		n.DefaultAction = "allow"
	}
	// The server lets a deny rule win over an allow rule wherever it stands,
	// also for the address that an allowed name resolves to.
	for _, d := range e.Deny {
		n.Egress = append(n.Egress, osb.NetworkRule{Action: "deny", Target: d.Masked().String()})
	}
	for _, a := range e.Allow {
		n.Egress = append(n.Egress, osb.NetworkRule{Action: "allow", Target: a})
	}
	return n
}

// CheckPolicy returns isle.ErrUnenforced unless a sandbox's network sidecar, whose
// answer is got or err, enforces e. Only the mode dns+nft counts: the default,
// dns, filters names and lets connections to addresses through.
func CheckPolicy(got *osb.PolicyStatusResponse, err error, e isle.Egress) error {
	if err != nil {
		return fmt.Errorf("%w: %w", isle.ErrUnenforced, err)
	}
	if got.EnforcementMode != "dns+nft" || got.Mode != "enforcing" || got.Policy == nil {
		return fmt.Errorf("%w: status %q, mode %q, enforcement %q", isle.ErrUnenforced, got.Status, got.Mode, got.EnforcementMode)
	}
	want := Policy(&e)
	if got.Policy.DefaultAction != want.DefaultAction {
		return fmt.Errorf("%w: default action %q", isle.ErrUnenforced, got.Policy.DefaultAction)
	}
	type rule struct{ action, target string }
	rules := map[rule]bool{}
	for _, r := range got.Policy.Egress {
		// A rule limited to ports denies less than one without.
		if len(r.Ports) == 0 {
			rules[rule{r.Action, canonical(r.Target)}] = true
		}
		if r.Action == "allow" && !allowed(e.Allow, r.Target) {
			return fmt.Errorf("%w: allows %q", isle.ErrUnenforced, r.Target)
		}
	}
	for _, r := range want.Egress {
		if !rules[rule{r.Action, canonical(r.Target)}] {
			return fmt.Errorf("%w: no rule to %s %s", isle.ErrUnenforced, r.Action, r.Target)
		}
	}
	return nil
}

func allowed(names []string, target string) bool {
	for _, n := range names {
		if strings.EqualFold(n, target) {
			return true
		}
	}
	return false
}

// canonical spells an address or prefix one way, and leaves a name alone.
func canonical(target string) string {
	if p, err := netip.ParsePrefix(target); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(target); err == nil {
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	return strings.ToLower(target)
}
