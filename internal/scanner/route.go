package scanner

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// HasRoute reports whether this host has a network route to an IP address.
// Connecting a UDP socket makes the kernel look the route up and sends no
// packet. Any other failure counts as a route, so that only a missing route
// keeps an address from being scanned.
func HasRoute(address string) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return true
	}
	// The port is never contacted; connect only requires one.
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), 9)))
	if err != nil {
		return !isNoRouteError(err)
	}
	_ = conn.Close()
	return true
}

// isNoRouteError recognizes the errors of a connect without a usable route:
// no matching route, an unreachable route, and a host whose IPv6 is turned
// off, which has no source address or no IPv6 sockets at all.
func isNoRouteError(err error) bool {
	for _, target := range []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// SetRouteCheck installs the check that tells whether the host has a route to
// an address; the application installs HasRoute. The scanner asks it before
// and after each scanner invocation, because a paused cycle can resume days
// later and one invocation can take hours. A connect scan without a route
// looks exactly like a scan of a host with only filtered ports, so an address
// without one is recorded as unreachable with model.StatusReasonNoRoute. Nil,
// the default, scans every address.
func (n *Nmap) SetRouteCheck(check func(address string) bool) {
	n.routeCheck = check
}

// withoutRoute returns the addresses that the host has no route to.
func (n *Nmap) withoutRoute(addresses []string) map[string]bool {
	if n.routeCheck == nil {
		return nil
	}
	var missing map[string]bool
	for _, address := range addresses {
		if n.routeCheck(address) {
			continue
		}
		if missing == nil {
			missing = map[string]bool{}
		}
		missing[address] = true
	}
	return missing
}

// excludeAddresses returns addresses without the excluded ones, in order.
func excludeAddresses(addresses []string, excluded map[string]bool) []string {
	if len(excluded) == 0 {
		return addresses
	}
	kept := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if !excluded[address] {
			kept = append(kept, address)
		}
	}
	return kept
}

// noRouteHostObservation is the evidence of an address that was not scanned
// because the host has no route to it.
func noRouteHostObservation(address, protocol string, pc config.Protocol, scannedPortCount int) model.HostObservation {
	return unreachableHostObservationWithPortCount(address, protocol, pc, model.StatusReasonNoRoute, scannedPortCount)
}

// markNoRoute records that the route to a scanned host was gone when its
// invocation ended. The scan cannot tell which of its probes still reached
// the host, so the ports it found stay as evidence only.
func markNoRoute(host *model.HostObservation) {
	host.Status, host.StatusReason = "unreachable", model.StatusReasonNoRoute
	for index := range host.Protocols {
		protocol := &host.Protocols[index]
		protocol.Status, protocol.StatusReason = "unreachable", model.StatusReasonNoRoute
		protocol.DiscoveryState = ""
	}
}

// markNaabuNoRoute records the addresses without a route in the hosts that
// Naabu discovery collects.
func markNaabuNoRoute(hosts map[string]model.HostObservation, missing map[string]bool) {
	for address := range missing {
		host := hosts[address]
		host.Address = address
		host.AddressFamily = addressFamily(address)
		host.Status, host.StatusReason = "unreachable", model.StatusReasonNoRoute
		hosts[address] = host
	}
}

func hostHasNoRoute(host model.HostObservation) bool {
	return host.StatusReason == model.StatusReasonNoRoute
}

// noRouteFragments collects the addresses, each with its protocol, that at
// least one fragment of a scan had no route to.
func noRouteFragments(fragments []model.Snapshot) map[string]bool {
	missing := map[string]bool{}
	for _, fragment := range fragments {
		for _, host := range fragment.Hosts {
			for _, protocol := range host.Protocols {
				if protocol.StatusReason == model.StatusReasonNoRoute {
					missing[noRouteKey(host.Address, protocol.Protocol)] = true
				}
			}
		}
	}
	return missing
}

func noRouteKey(address, protocol string) string {
	return normalizeAddress(address) + "\x00" + strings.ToLower(protocol)
}

// observedPorts returns the ports of a fragment's unit without the evidence
// of addresses that another fragment of the scan had no route to. Such an
// address was scanned only in part, so what the other part found must not be
// compared. A port that only such addresses exposed is left out.
func observedPorts(unit model.Unit, missing map[string]bool) []model.PortState {
	if len(missing) == 0 {
		return unit.Ports
	}
	ports := make([]model.PortState, 0, len(unit.Ports))
	for _, port := range unit.Ports {
		evidence := make([]string, 0, len(port.Evidence))
		for _, address := range port.Evidence {
			if !missing[noRouteKey(address, unit.Protocol)] {
				evidence = append(evidence, address)
			}
		}
		if len(evidence) == 0 && len(port.Evidence) > 0 {
			continue
		}
		port.Evidence = evidence
		ports = append(ports, port)
	}
	return ports
}
