package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func deploymentWithWeb(web Web) Config {
	return Config{Version: 1, Database: "db", Retention: Duration(24 * time.Hour), Scheduler: Scheduler{MaxConcurrent: 1}, Web: web}
}

// A listener on another address than loopback needs web.allowed_peers with
// exact addresses, and the settings without which the console would answer no
// request of the proxy or give every client one address. Each refusal names
// the setting to correct.
func TestRemoteListenerNeedsItsProxySettings(t *testing.T) {
	t.Parallel()
	valid := func() Web {
		return Web{
			Listen:         "0.0.0.0:8080",
			AllowedPeers:   []string{"10.89.0.2"},
			TrustedProxies: []string{"10.89.0.2"},
			AllowedHosts:   []string{"edgewatch.example.com"},
		}
	}
	for _, test := range []struct {
		name   string
		change func(*Web)
		want   string // "" when the settings are valid
	}{
		{"an IPv4 address of every interface", func(*Web) {}, ""},
		{"one IPv4 address", func(w *Web) { w.Listen = "10.89.0.3:8080" }, ""},
		{"an IPv4-mapped address", func(w *Web) { w.Listen = "[::ffff:10.89.0.3]:8080" }, ""},
		{"an IPv4-mapped peer", func(w *Web) { w.AllowedPeers = []string{" ::ffff:10.89.0.2 "} }, ""},
		{"an IPv6 proxy", func(w *Web) {
			w.Listen, w.AllowedPeers, w.TrustedProxies = "[::]:8080", []string{"2001:db8::2"}, []string{"2001:db8::2/128"}
		}, ""},
		{"a trusted network that contains the peer", func(w *Web) { w.TrustedProxies = []string{"192.0.2.0/24", "10.89.0.0/24"} }, ""},
		{"a trusted address of no peer besides the proxy", func(w *Web) { w.TrustedProxies = []string{"10.89.0.2", "192.0.2.7"} }, ""},
		{"a trusted network of no peer after the proxy's", func(w *Web) { w.TrustedProxies = []string{"10.89.0.0/24", "192.0.2.0/24"} }, ""},
		{"the lower part of the IPv4 addresses trusted", func(w *Web) { w.TrustedProxies = []string{"10.89.0.2", "0.0.0.0/8"} }, ""},
		{"the upper half of the IPv4 addresses trusted", func(w *Web) { w.TrustedProxies = []string{"10.89.0.2", "128.0.0.0/1"} }, ""},
		{"the lower part of the IPv6 addresses trusted", func(w *Web) { w.TrustedProxies = []string{"10.89.0.2", "::/8"} }, ""},
		{"an IPv4-mapped trusted proxy", func(w *Web) { w.TrustedProxies = []string{"::ffff:10.89.0.2"} }, ""},
		{"an IPv4 link-local peer", func(w *Web) {
			w.AllowedPeers, w.TrustedProxies = []string{"169.254.7.7"}, []string{"169.254.7.7"}
		}, ""},
		{"a peer that is no proxy besides the proxy", func(w *Web) { w.AllowedPeers = append(w.AllowedPeers, "10.89.0.9") }, ""},
		{"the RFC 7239 header", func(w *Web) { w.ForwardedHeader = "forwarded" }, ""},

		{"no peer", func(w *Web) { w.AllowedPeers = nil }, "web.listen must be a loopback address unless web.allowed_peers"},
		{"an empty peer list", func(w *Web) { w.AllowedPeers = []string{} }, "web.listen must be a loopback address unless web.allowed_peers"},
		{"a network as peer", func(w *Web) { w.AllowedPeers = []string{"10.89.0.0/24"} }, "web.allowed_peers[0]"},
		{"one address in CIDR form as peer", func(w *Web) { w.AllowedPeers = []string{"10.89.0.2", "10.89.0.2/32"} }, "web.allowed_peers[1]"},
		{"a container name as peer", func(w *Web) { w.AllowedPeers = []string{"traefik"} }, "web.allowed_peers[0]"},
		{"an empty peer", func(w *Web) { w.AllowedPeers = []string{""} }, "web.allowed_peers[0]"},
		{"every address as peer", func(w *Web) { w.AllowedPeers = []string{"0.0.0.0"} }, "web.allowed_peers[0]"},
		{"a multicast peer", func(w *Web) { w.AllowedPeers = []string{"224.0.0.1"} }, "web.allowed_peers[0]"},
		{"an IPv6 link-local peer", func(w *Web) { w.AllowedPeers = []string{"10.89.0.2", "fe80::2"} }, "web.allowed_peers[1]"},
		{"an IPv4-mapped peer with a zone", func(w *Web) { w.AllowedPeers = []string{"::ffff:10.89.0.2%eth0"} }, "web.allowed_peers[0]"},
		{"a peer with a zone", func(w *Web) { w.AllowedPeers = []string{"2001:db8::2%eth0"} }, "web.allowed_peers[0]"},
		{"a link-local peer with a zone", func(w *Web) { w.AllowedPeers = []string{"fe80::1%eth0"} }, "web.allowed_peers[0]"},
		{"no approved host", func(w *Web) { w.AllowedHosts = nil }, "web.allowed_hosts"},
		{"no forwarding header", func(w *Web) { w.ForwardedHeader = " None " }, "web.forwarded_header"},
		{"no trusted proxy", func(w *Web) { w.TrustedProxies = nil }, "web.trusted_proxies"},
		{"a trusted proxy that is no peer", func(w *Web) { w.TrustedProxies = []string{"10.89.0.4", "10.90.0.0/24"} }, "web.trusted_proxies"},
		{"every IPv4 address trusted", func(w *Web) { w.TrustedProxies = []string{"10.89.0.2", "0.0.0.0/0"} }, "must not contain every address"},
		{"every IPv4 address trusted in IPv6 form", func(w *Web) { w.TrustedProxies = []string{"10.89.0.2", "::ffff:0:0/96"} }, "must not contain every address"},
		{"every IPv6 address trusted", func(w *Web) { w.TrustedProxies = []string{"10.89.0.2", "::/0"} }, "must not contain every address"},
		{"a malformed trusted proxy", func(w *Web) { w.TrustedProxies = []string{"10.89.0.2", "proxy"} }, "web.trusted_proxies[1]"},
		{"port 0", func(w *Web) { w.Listen = "0.0.0.0:0" }, "web.listen port"},
		{"a port that is no number", func(w *Web) { w.Listen = "0.0.0.0:http" }, "web.listen port"},
		{"a host name", func(w *Web) { w.Listen = "edgewatch:8080" }, "web.listen must be a loopback address"},
		{"no host", func(w *Web) { w.Listen = ":8080" }, "web.listen must be a host:port address"},
		{"an address with a zone", func(w *Web) { w.Listen = "[fe80::1%eth0]:8080" }, "web.listen must be a loopback address"},
	} {
		web := valid()
		test.change(&web)
		err := deploymentWithWeb(web).ValidateDeployment()
		switch {
		case test.want == "" && err != nil:
			t.Errorf("%s was refused: %v", test.name, err)
		case test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)):
			t.Errorf("%s = %v, want an error with %q", test.name, err, test.want)
		}
	}
}

// None of the rules of a remote listener applies to a loopback one: every
// combination of the proxy settings that a loopback listener accepted before
// web.allowed_peers existed stays valid, and the key itself changes nothing
// there, so an operator can go back to loopback by changing web.listen only.
func TestLoopbackListenerKeepsItsProxySettings(t *testing.T) {
	t.Parallel()
	for _, listen := range []string{"127.0.0.1:8080", "127.8.8.8:8080", "[::1]:8080", "[::ffff:127.0.0.1]:8080"} {
		for _, web := range []Web{
			{},
			{ForwardedHeader: "none"},
			{AllowedHosts: []string{"edgewatch.example.com"}},
			{TrustedProxies: []string{"172.18.0.0/16"}},
			{TrustedProxies: []string{"0.0.0.0/0", "::/0"}},
			{AllowedPeers: []string{"10.89.0.2"}},
		} {
			web.Listen = listen
			if web.RemoteListener() {
				t.Errorf("%s counts as a remote listener", listen)
			}
			if err := deploymentWithWeb(web).ValidateDeployment(); err != nil {
				t.Errorf("%+v was refused: %v", web, err)
			}
		}
	}
	if err := deploymentWithWeb(Web{Listen: "127.0.0.1:8080", AllowedPeers: []string{"10.89.0.0/24"}}).ValidateDeployment(); err == nil {
		t.Error("a network in web.allowed_peers was accepted beside a loopback listener")
	}
}

func TestAllowedPeersLoadFromYAML(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	contents := "database: " + filepath.Join(dir, "edgewatch.db") + `
retention: 24h
web:
  listen: 10.89.0.3:8080
  allowed_peers: [10.89.0.2, "::ffff:10.89.0.9"]
  trusted_proxies: [10.89.0.2]
  allowed_hosts: [edgewatch.example.com]
`
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	peers, err := cfg.Web.PeerAddresses()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, peer := range peers {
		got = append(got, peer.String())
	}
	if !cfg.Web.RemoteListener() || !slices.Equal(got, []string{"10.89.0.2", "10.89.0.9"}) {
		t.Fatalf("remote listener = %v, peers = %v", cfg.Web.RemoteListener(), got)
	}
}
