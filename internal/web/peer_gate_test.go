package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/app"
	"github.com/crypt0rr/edgewatch/internal/config"
)

// queuedConn is a connection from remote that records whether it was closed
// or read.
type queuedConn struct {
	net.Conn
	remote       string
	closed, read bool
}

func (c *queuedConn) RemoteAddr() net.Addr     { return queuedAddr(c.remote) }
func (c *queuedConn) Close() error             { c.closed = true; return nil }
func (c *queuedConn) Read([]byte) (int, error) { c.read = true; return 0, io.EOF }

type queuedAddr string

func (queuedAddr) Network() string  { return "tcp" }
func (a queuedAddr) String() string { return string(a) }

// queuedListener accepts conns, and then is closed.
type queuedListener struct {
	net.Listener
	conns []*queuedConn
}

func (l *queuedListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, net.ErrClosed
	}
	conn := l.conns[0]
	l.conns = l.conns[1:]
	return conn, nil
}

// The gate accepts loopback peers and the listed addresses, in IPv4-mapped
// form too, and closes every other connection without reading it. It logs the
// first refused peer, and not each of them.
func TestPeerGateAcceptsOnlyListedPeers(t *testing.T) {
	t.Parallel()
	var accepted, refused, queue []*queuedConn
	for _, test := range []struct {
		remote string
		want   bool
	}{
		{"10.89.0.7:1000", false},
		{"10.89.0.2:1000", true},
		{"[::ffff:10.89.0.2]:1000", true},
		{"[::ffff:10.89.0.7]:1000", false},
		{"127.0.0.1:1000", true},
		{"127.9.9.9:1000", true},
		{"[::1]:1000", true},
		{"[2001:db8::2]:1000", true},
		{"[2001:db8::3]:1000", false},
		{"[fe80::2%eth0]:1000", false},
		{"10.89.0.1:1000", false},
		{"10.89.0.20:1000", false},
		{"0.0.0.0:1000", false},
		{"not an address", false},
		{"", false},
	} {
		conn := &queuedConn{remote: test.remote}
		queue = append(queue, conn)
		if test.want {
			accepted = append(accepted, conn)
		} else {
			refused = append(refused, conn)
		}
	}
	var logs bytes.Buffer
	gate := &peerGate{
		Listener: &queuedListener{conns: queue},
		peers:    []netip.Addr{netip.MustParseAddr("10.89.0.2"), netip.MustParseAddr("2001:db8::2")},
		log:      slog.New(slog.NewTextHandler(&logs, nil)),
	}
	for _, want := range accepted {
		conn, err := gate.Accept()
		if err != nil || conn != net.Conn(want) {
			t.Fatalf("Accept = %v, %v, want the connection from %s", conn, err, want.remote)
		}
		if want.closed {
			t.Errorf("the connection from %s was closed", want.remote)
		}
	}
	if _, err := gate.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept of a closed listener = %v, want net.ErrClosed", err)
	}
	for _, conn := range refused {
		if !conn.closed || conn.read {
			t.Errorf("connection from %q: closed = %t, read = %t, want it closed unread", conn.remote, conn.closed, conn.read)
		}
	}
	if output := logs.String(); strings.Count(output, "level=WARN") != 1 || !strings.Contains(output, "peer=10.89.0.7") || !strings.Contains(output, "web.allowed_peers") {
		t.Errorf("log of the refused peers = %q, want one warning that names the first", output)
	}

	// The next refusal is logged again once the interval has passed.
	gate.logged = time.Now().Add(-peerRefusalLogInterval)
	gate.Listener = &queuedListener{conns: []*queuedConn{{remote: "10.89.0.8:1000"}}}
	_, _ = gate.Accept()
	if !strings.Contains(logs.String(), "peer=10.89.0.8") {
		t.Errorf("no refusal was logged after the interval: %q", logs.String())
	}
	gate.log, gate.logged = nil, time.Time{}
	gate.Listener = &queuedListener{conns: []*queuedConn{{remote: "10.89.0.8:1000"}}}
	if _, err := gate.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a refusal without a logger = %v", err)
	}
}

// The addresses of the network interfaces are no peers: the daemon's own
// requests, such as a unit's webhook, come from them.
func TestOwnAddressesAreNoPeers(t *testing.T) {
	t.Parallel()
	own := []net.Addr{
		&net.UnixAddr{Name: "ignored"},
		&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.IPv4(10, 89, 0, 3), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::3"), Mask: net.CIDRMask(64, 128)},
	}
	for peer, refused := range map[string]bool{
		"10.89.0.3": true, "2001:db8::3": true,
		"10.89.0.2": false, "2001:db8::2": false, "127.0.0.1": false,
	} {
		err := refuseOwnPeers([]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr(peer)}, own)
		if errors.Is(err, ErrOwnPeer) != refused || (err != nil) != refused {
			t.Errorf("own address check of %s = %v, want refused = %t", peer, err, refused)
		}
	}
}

// Only a listener that is not loopback gets the gate. A loopback listener
// stays the plain one, with or without web.allowed_peers, because it can have
// a peer that connects from another address of the host. A remote listener on
// an IPv4 address, in either form, opens no IPv6 one.
func TestListenConsoleGatesOnlyARemoteListener(t *testing.T) {
	t.Parallel()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	listener, got, err := listenConsole(config.Web{Listen: address, AllowedPeers: []string{"192.0.2.10"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, plain := listener.(*net.TCPListener); !plain || got != address {
		t.Errorf("loopback listener = %T on %s, want the plain listener on %s", listener, got, address)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	for _, listen := range []string{"0.0.0.0:0", "[::ffff:0.0.0.0]:0"} {
		listener, _, err := listenConsole(config.Web{Listen: listen, AllowedPeers: []string{"192.0.2.10"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		bound, _ := listener.Addr().(*net.TCPAddr)
		if gate, gated := listener.(*peerGate); !gated || bound == nil || bound.AddrPort().Addr().Is6() {
			t.Errorf("listener on %s = %T on %s, want a gated IPv4 listener", listen, listener, listener.Addr())
		} else if want := []netip.Addr{netip.MustParseAddr("192.0.2.10")}; !slices.Equal(gate.peers, want) {
			t.Errorf("listener on %s admits %v, want %v", listen, gate.peers, want)
		}
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}

	for name, settings := range map[string]config.Web{
		"without peers":              {Listen: "0.0.0.0:0"},
		"with a network as peer":     {Listen: "0.0.0.0:0", AllowedPeers: []string{"192.0.2.0/24"}},
		"on a port out of range":     {Listen: "0.0.0.0:65536", AllowedPeers: []string{"192.0.2.10"}},
		"on a loopback without port": {Listen: "127.0.0.1", AllowedPeers: []string{"192.0.2.10"}},
	} {
		if listener, _, err := listenConsole(settings, nil); err == nil {
			_ = listener.Close()
			t.Errorf("a listener %s was opened", name)
		}
	}
}

// ownAddress returns an IPv4 address of a network interface that is not
// loopback. A connection to it comes from the same address.
func ownAddress(t *testing.T) string {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok && network.IP.To4() != nil && network.IP.IsGlobalUnicast() {
			return network.IP.String()
		}
	}
	t.Skip("this host has no IPv4 address besides loopback")
	return ""
}

// waitForRefusedPeerLog waits until logs names peer as refused. The gate closes
// a connection before it logs the refusal, so the client can see the close
// first.
func waitForRefusedPeerLog(t *testing.T, logs *lockedBuffer, peer string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(logs.String(), "peer="+peer) {
		if time.Now().After(deadline) {
			t.Fatalf("the refused peer was not logged: %s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// With real connections, a listener on 0.0.0.0 answers a loopback peer and
// refuses one that connects from the host's own address, while the startup
// server has the listener and after the console took it over. It accepts IPv4
// only, and the host's own address cannot be allowed as a peer.
func TestRemoteListenerGatesTheStartupServerAndTheConsole(t *testing.T) {
	t.Parallel()
	own := ownAddress(t)
	settings := config.Web{Listen: "0.0.0.0:0", AllowedPeers: []string{own}}
	if startup, err := ListenForStartup(settings, filepath.Join(t.TempDir(), "edgewatch.db"), "", nil); err == nil {
		_ = startup.Close()
		t.Fatalf("the listener allows %s, an address of this host, as a peer", own)
	} else if !errors.Is(err, ErrOwnPeer) || !strings.Contains(err.Error(), own) {
		t.Errorf("refusal of an own address = %v, want it to name %s", err, own)
	}

	settings = config.Web{Listen: "0.0.0.0:0", AllowedPeers: []string{"192.0.2.10"}, TrustedProxies: []string{"192.0.2.10"}, AllowedHosts: []string{"edgewatch.example.com"}}
	var logs lockedBuffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	server, _, _ := newUsersTestServer(t)
	server.Log = logger
	startup, err := ListenForStartup(settings, server.Store.Path, "", logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = startup.Close() })
	bound := startup.handoff.listener.Addr().(*net.TCPAddr)
	if bound.IP.To4() == nil {
		t.Errorf("0.0.0.0 opened %s, want an IPv4 listener", bound)
	}
	_, port, err := net.SplitHostPort(bound.String())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(host, path string) (int, error) {
		response, err := client.Get("http://" + net.JoinHostPort(host, port) + path)
		if err != nil {
			return 0, err
		}
		return response.StatusCode, response.Body.Close()
	}
	refused := func(stage string) {
		t.Helper()
		for _, path := range []string{"/", "/healthz", "/metrics", "/source", "/api/v1/setup/status", "/api/public/v1/dashboard"} {
			if status, err := get(own, path); err == nil {
				t.Errorf("%s: GET %s from an unlisted peer = %d, want a closed connection", stage, path, status)
			}
		}
	}
	if status, err := get("127.0.0.1", "/api/v1/setup/status"); err != nil || status != http.StatusServiceUnavailable {
		t.Errorf("startup server for a loopback peer = %d, %v, want 503", status, err)
	}
	refused("startup server")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.ServeStartupListener(ctx, startup) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("shutdown of the console = %v", err)
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, err := get("127.0.0.1", "/api/v1/setup/status")
		if err == nil && status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("console for a loopback peer = %d, %v, want 200", status, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	refused("console")
	waitForRefusedPeerLog(t, &logs, own)
}

// When the startup server could not open the listener, the console opens it,
// with the same gate, and logs a refused peer.
func TestListenAndServeGatesARemoteListener(t *testing.T) {
	t.Parallel()
	own := ownAddress(t)
	var logs lockedBuffer
	server, _, _ := newUsersTestServer(t)
	server.Log = slog.New(slog.NewTextHandler(&logs, nil))
	if err := server.ListenAndServe(context.Background(), "0.0.0.0:0"); err == nil {
		t.Fatal("a remote listener was opened without web.allowed_peers")
	}
	server.App.Config.Web.AllowedPeers = []string{"192.0.2.10"}
	probe, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe(ctx, address) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("shutdown of the console = %v", err)
		}
	}()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(host string) (int, error) {
		response, err := client.Get("http://" + net.JoinHostPort(host, port) + "/api/v1/setup/status")
		if err != nil {
			return 0, err
		}
		return response.StatusCode, response.Body.Close()
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, err := get("127.0.0.1")
		if err == nil && status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("console for a loopback peer = %d, %v, want 200", status, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status, err := get(own); err == nil {
		t.Errorf("console for an unlisted peer = %d, want a closed connection", status)
	}
	waitForRefusedPeerLog(t, &logs, own)
}

// Through the proxy, the console answers only the names in web.allowed_hosts
// and the loopback names. The listener's own address is no such name: with
// 0.0.0.0, or with an address that another service of the network can name, it
// would approve requests that did not come for the console.
func TestRemoteListenerAddressIsNoRequestHost(t *testing.T) {
	t.Parallel()
	for _, listen := range []string{"0.0.0.0:8080", "10.89.0.3:8080", "[2001:db8::3]:8080"} {
		server := &Server{App: &app.App{Config: &config.Config{Web: config.Web{Listen: listen, AllowedHosts: []string{"edgewatch.example.com"}}}}}
		for host, want := range map[string]bool{listen: false, "edgewatch.example.com": true, "localhost:8080": true, "127.0.0.1:8080": true} {
			request := httptest.NewRequest(http.MethodGet, "http://placeholder/api/v1/status", nil)
			request.Host = host
			if got := server.validateRequestHost(request); got != want {
				t.Errorf("listener %s, Host %s: accepted = %t, want %t", listen, host, got, want)
			}
		}
	}
}

// Both servers tell the authentication manager about a remote listener: a peer
// that is not loopback uses the Secure cookie, and the limits recognize a
// proxy that names no client, also when only a trusted network contains it. With
// a loopback listener neither changes.
func TestServersConfigureTheRemoteListenerRules(t *testing.T) {
	t.Parallel()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for listen, remote := range map[string]bool{"[::]:8080": true, "127.0.0.1:8080": false} {
		settings := config.Web{Listen: listen, AllowedPeers: []string{"2001:db8::2"}, TrustedProxies: []string{"2001:db8::/64"}, AllowedHosts: []string{"edgewatch.example.com"}}
		identity := "2001:db8::/64"
		if remote {
			identity = "2001:db8::2"
		}
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
		request.RemoteAddr = "[2001:db8::2]:443"
		for name, server := range map[string]*Server{
			"console": NewServer(&app.App{Config: &config.Config{Web: settings}}, nil, quiet),
			"startup": newStartupServer(settings, "", "", quiet),
		} {
			if got := server.sessionCookieSecure(request); got != remote {
				t.Errorf("%s server on %s: Secure cookie for the proxy = %t, want %t", name, listen, got, remote)
			}
			if got := server.rateLimitIdentity(request); got != identity {
				t.Errorf("%s server on %s: identity of the proxy = %s, want %s", name, listen, got, identity)
			}
		}
	}
}
