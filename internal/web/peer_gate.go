package web

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/crypt0rr/edgewatch/internal/auth"
	"github.com/crypt0rr/edgewatch/internal/config"
)

// ErrOwnPeer reports that web.allowed_peers contains an address of EdgeWatch
// itself. Unlike an address that is in use, waiting does not help, so the
// daemon stops before it migrates the database.
var ErrOwnPeer = errors.New("web.allowed_peers must not contain an address of EdgeWatch itself; list the address from which the reverse proxy connects")

// peerRefusalLogInterval is how often a refused connection is logged at most.
const peerRefusalLogInterval = time.Minute

// peerGate accepts connections only from loopback addresses and from peers,
// the addresses of web.allowed_peers. It closes every other connection before
// it reads a byte of it, so an unlisted peer reaches neither the HTTP server
// nor any path, of the startup server and the console alike.
type peerGate struct {
	net.Listener
	peers []netip.Addr
	log   *slog.Logger
	// logged is when a refused connection was last logged. Only one goroutine
	// accepts from the listener, so it needs no lock.
	logged time.Time
}

// listenRemote opens a listener on settings.Listen, an address that is not
// loopback, behind a peerGate.
func listenRemote(settings config.Web, logger *slog.Logger) (net.Listener, string, error) {
	address := settings.Listen
	peers, err := settings.PeerAddresses()
	if err != nil {
		return nil, address, err
	}
	if len(peers) == 0 {
		return nil, address, errors.New("web listener must be a loopback address unless web.allowed_peers lists the peers that may connect to it")
	}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return nil, address, fmt.Errorf("read the addresses of the network interfaces: %w", err)
	}
	if err := refuseOwnPeers(peers, own); err != nil {
		return nil, address, err
	}
	// "tcp" would open 0.0.0.0 for every IPv6 address as well.
	network := "tcp"
	if parsed, err := netip.ParseAddrPort(address); err == nil && parsed.Addr().Unmap().Is4() {
		network = "tcp4"
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		return nil, address, err
	}
	return &peerGate{Listener: listener, peers: peers, log: logger}, address, nil
}

// configureRemoteListener tells manager about a listener that is not loopback.
// The configuration has been validated, so its peers are well formed; if they
// were not, listenRemote would open no listener.
func configureRemoteListener(manager *auth.Manager, settings config.Web) {
	if settings.RemoteListener() {
		peers, _ := settings.PeerAddresses()
		manager.SetRemoteListener(peers)
	}
}

// refuseOwnPeers refuses peers that contain one of own, the addresses of the
// network interfaces. A request that the daemon sends to its own listener
// comes from such an address, so a business unit's webhook could use the
// console as a proxy does.
func refuseOwnPeers(peers []netip.Addr, own []net.Addr) error {
	for _, address := range own {
		network, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(network.IP)
		if addr = addr.Unmap(); ok && !addr.IsLoopback() && slices.Contains(peers, addr) {
			return fmt.Errorf("%w: %s", ErrOwnPeer, addr)
		}
	}
	return nil
}

// Accept returns the next connection of an allowed peer.
func (g *peerGate) Accept() (net.Conn, error) {
	for {
		conn, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}
		// An address that cannot be read is invalid, which no peer is.
		remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		peer := remote.Addr().Unmap()
		if peer.IsLoopback() || slices.Contains(g.peers, peer) {
			return conn, nil
		}
		_ = conn.Close()
		if now := time.Now(); g.log != nil && now.Sub(g.logged) >= peerRefusalLogInterval {
			g.logged = now
			g.log.Warn("refused a connection to the web interface from a peer that web.allowed_peers does not list", "peer", peer.String(), "hint", "if the address is a reverse proxy that you run, add it to web.allowed_peers and web.trusted_proxies")
		}
	}
}
