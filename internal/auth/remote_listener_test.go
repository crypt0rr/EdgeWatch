package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// remoteProxyPeer is a trusted proxy of a listener that is not loopback.
const remoteProxyPeer = "172.29.0.2:443"

// trustRemoteProxy configures the manager as the web server does for a
// listener that is not loopback, whose proxy connects from remoteProxyPeer.
func trustRemoteProxy(t *testing.T, m *Manager) {
	t.Helper()
	if err := m.SetTrustedProxies([]string{"172.29.0.2"}); err != nil {
		t.Fatal(err)
	}
	m.SetRemoteListener([]netip.Addr{netip.MustParseAddr("172.29.0.2")})
}

// On a listener that is not loopback, every peer that is not loopback uses the
// Secure cookie, whatever Host, scheme, and client address it sends. On a
// loopback listener the Host decides, as before, also for a peer that connects
// from another address of the host.
func TestRemoteListenerPeersUseTheSecureCookie(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		remote     bool
		peer, host string
		want       bool
	}{
		{true, remoteProxyPeer, "127.0.0.1:8080", true},
		{true, remoteProxyPeer, "localhost", true},
		{true, remoteProxyPeer, "edgewatch.example.com", true},
		{true, "172.29.0.9:443", "127.0.0.1:8080", true},
		{true, "[2001:db8::2]:443", "[::1]:8080", true},
		{true, "not-an-address", "127.0.0.1:8080", true},
		{true, "127.0.0.1:443", "127.0.0.1:8080", false},
		{true, "[::1]:443", "localhost:8080", false},
		{false, remoteProxyPeer, "127.0.0.1:8080", false},
		{false, "127.0.0.1:443", "127.0.0.1:8080", false},
		{false, "127.0.0.1:443", "edgewatch.example.com", true},
	} {
		m := NewManager(nil)
		if test.remote {
			trustRemoteProxy(t, m)
		} else if err := m.SetTrustedProxies([]string{"172.29.0.2"}); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
		request.RemoteAddr, request.Host = test.peer, test.host
		request.Header.Set("X-Forwarded-For", "127.0.0.1")
		if got := m.SessionCookieSecure(request); got != test.want {
			t.Errorf("remote listener %t, peer %s, Host %s: Secure = %t, want %t", test.remote, test.peer, test.host, got, test.want)
		}
	}
}

// The rate limits recognize a proxy that named no client by its full address,
// so an IPv6 proxy is not counted together with the clients of its network. A
// client keeps the identity of its network, also when the operator trusts that
// network, or the proxy names it with a zone. On a loopback listener the proxy is
// counted by its network, and a client with a zone as the proxy, as before.
func TestRemoteListenerProxyKeepsItsIPv6Identity(t *testing.T) {
	t.Parallel()
	m := NewManager(nil)
	if err := m.SetTrustedProxies([]string{"2001:db8::2", "fd00:1::/32"}); err != nil {
		t.Fatal(err)
	}
	identity := func(peer, client string) string {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		request.RemoteAddr = peer
		if client != "" {
			request.Header.Set("X-Forwarded-For", client)
		}
		return m.RateLimitIdentity(request)
	}
	for _, client := range []string{"", "fe80::9%eth0"} {
		if got := identity("[2001:db8::2]:443", client); got != "2001:db8::/64" {
			t.Errorf("identity with client %q on a loopback listener = %q", client, got)
		}
	}
	m.SetRemoteListener([]netip.Addr{netip.MustParseAddr("2001:db8::2")})
	for _, test := range []struct{ peer, client, want string }{
		{"[2001:db8::2]:443", "", "2001:db8::2"},
		{"[2001:db8::2]:443", "2001:db8::2", "2001:db8::2"},
		{"[2001:db8::2]:443", "2001:db8::7", "2001:db8::/64"},
		{"[2001:db8::9]:443", "2001:db8::7", "2001:db8::/64"},
		{"[2001:db8::2]:443", "fd00:1::7", "fd00:1::/64"},
		{"[2001:db8::2]:443", "fe80::9%eth0", "fe80::/64"},
		{"[2001:db8::2]:443", "203.0.113.9, [fe80::9%25eth0]:40000", "fe80::/64"},
	} {
		if got := identity(test.peer, test.client); got != test.want {
			t.Errorf("identity of peer %s with client %q = %q, want %q", test.peer, test.client, got, test.want)
		}
	}
}

// A trusted proxy of a listener that is not loopback, whose requests name no
// client, stands for all of its clients, so five wrong passwords start the
// two-second cooldown of a shared address instead of locking every client out
// for five minutes. A client that the proxy names, and a peer that is no
// trusted proxy, keep the hard limit under their own address, which no header
// that the peer sends can change. On a loopback listener nothing changes.
func TestRemoteListenerSharedProxyGetsTheShortCooldown(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name       string
		remote     bool
		peer       string
		client     func(attempt int) string
		retryAfter string
	}{
		{"a proxy that names no client", true, remoteProxyPeer, func(int) string { return "" }, "2"},
		{"a proxy that names itself", true, remoteProxyPeer, func(int) string { return "172.29.0.2" }, "2"},
		{"a proxy that sends no address", true, remoteProxyPeer, func(int) string { return "unknown" }, "2"},
		{"a proxy that names a client", true, remoteProxyPeer, func(int) string { return "198.51.100.7" }, "300"},
		{"a client that claims other clients through the proxy", true, remoteProxyPeer, func(attempt int) string {
			return "203.0.113." + string(rune('1'+attempt)) + ", 198.51.100.7"
		}, "300"},
		{"a peer that is no proxy and claims other clients", true, "172.29.0.9:443", func(attempt int) string {
			return "203.0.113." + string(rune('1'+attempt))
		}, "300"},
		{"a proxy that names no client on a loopback listener", false, remoteProxyPeer, func(int) string { return "" }, "300"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			now := time.Date(2026, time.December, 22, 12, 0, 0, 0, time.UTC)
			s, _ := clientBudgetStore(t, now)
			m := NewManager(s)
			m.Now = func() time.Time { return now }
			if test.remote {
				trustRemoteProxy(t, m)
			} else if err := m.SetTrustedProxies([]string{"172.29.0.2"}); err != nil {
				t.Fatal(err)
			}
			signIn := func(attempt int, client, password string) error {
				request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
				request.RemoteAddr = test.peer
				if client != "" {
					request.Header.Set("X-Forwarded-For", client)
				}
				_, _, err := m.LoginAs(ctx, request, "unit-admin", password, "", "")
				return err
			}
			for attempt := 0; attempt < authFailureThreshold; attempt++ {
				if err := signIn(attempt, test.client(attempt), "wrong password"); err == nil || errors.Is(err, ErrRateLimited) {
					t.Fatalf("wrong sign-in %d = %v, want a failure", attempt+1, err)
				}
			}
			right := "unit-admin password"
			if err := signIn(authFailureThreshold, test.client(authFailureThreshold), right); !errors.Is(err, ErrRateLimited) || RetryAfterHeaderValue(err) != test.retryAfter {
				t.Fatalf("sign-in after %d failures = %v (Retry-After %s), want Retry-After %s", authFailureThreshold, err, RetryAfterHeaderValue(err), test.retryAfter)
			}
			if test.peer == remoteProxyPeer {
				if err := signIn(0, "192.0.2.44", right); err != nil {
					t.Errorf("sign-in of another client that the proxy names = %v", err)
				}
			}
			now = now.Add(authSharedLoopbackRetryDelay)
			err := signIn(authFailureThreshold, test.client(authFailureThreshold), right)
			if test.retryAfter == "2" && err != nil {
				t.Errorf("sign-in after the cooldown = %v", err)
			}
			if test.retryAfter == "300" && !errors.Is(err, ErrRateLimited) {
				t.Errorf("sign-in two seconds later = %v, want the five-minute block", err)
			}
		})
	}
}

// Only an address that the operator listed exactly counts as a shared proxy: a
// listed peer that a trusted network contains, or a trusted proxy given as one
// address, such as the gateway that a container engine presents for every
// client. A client whose address merely lies in a trusted network keeps the
// hard limits, and gains nothing by rotating its addresses there.
func TestRemoteListenerClientsInATrustedNetworkKeepTheHardLimits(t *testing.T) {
	t.Parallel()
	fixed := func(address string) func(int) string { return func(int) string { return address } }
	for _, test := range []struct {
		name       string
		peer       string
		trusted    []string
		client     func(attempt int) string
		retryAfter string
	}{
		{"an IPv6 client that rotates its addresses", "fd00:1::2", []string{"fd00::/8"}, func(attempt int) string {
			return fmt.Sprintf("fd00:7::%x", attempt+1)
		}, "300"},
		{"a client that the proxy names with a zone", "10.89.0.2", []string{"10.89.0.2"}, fixed("fe80::9%eth0"), "300"},
		{"an IPv4 client", "10.89.0.2", []string{"10.0.0.0/8"}, fixed("10.20.30.40"), "300"},
		{"a gateway that only a trusted network contains", "10.89.0.2", []string{"10.89.0.0/24"}, fixed("10.89.0.1"), "300"},
		{"a gateway that is a trusted proxy", "10.89.0.2", []string{"10.89.0.0/24", "10.89.0.1"}, fixed("10.89.0.1"), "2"},
		{"an IPv6 gateway that is a trusted proxy", "fd00:1::2", []string{"fd00:1::2", "fd00:1::1/128"}, fixed("fd00:1::1"), "2"},
		{"a proxy in a trusted network that names no client", "10.89.0.2", []string{"10.89.0.0/24"}, fixed(""), "2"},
		{"an IPv6 proxy in a trusted network that names no client", "fd00:1::2", []string{"fd00:1::/64"}, fixed(""), "2"},
		{"a listed peer that is no trusted proxy", "10.89.0.9", []string{"10.89.0.2"}, fixed(""), "300"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			now := time.Date(2026, time.December, 22, 12, 0, 0, 0, time.UTC)
			s, _ := clientBudgetStore(t, now)
			m := NewManager(s)
			m.Now = func() time.Time { return now }
			if err := m.SetTrustedProxies(test.trusted); err != nil {
				t.Fatal(err)
			}
			m.SetRemoteListener([]netip.Addr{netip.MustParseAddr(test.peer)})
			signIn := func(attempt int) error {
				request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
				request.RemoteAddr = net.JoinHostPort(test.peer, "443")
				if client := test.client(attempt); client != "" {
					request.Header.Set("X-Forwarded-For", client)
				}
				_, _, err := m.LoginAs(ctx, request, "unit-admin", "wrong password", "", "")
				return err
			}
			for attempt := 0; attempt < authFailureThreshold; attempt++ {
				if err := signIn(attempt); err == nil || errors.Is(err, ErrRateLimited) {
					t.Fatalf("wrong sign-in %d = %v, want a failure", attempt+1, err)
				}
			}
			if err := signIn(authFailureThreshold); !errors.Is(err, ErrRateLimited) || RetryAfterHeaderValue(err) != test.retryAfter {
				t.Fatalf("sign-in after %d failures = %v (Retry-After %s), want Retry-After %s", authFailureThreshold, err, RetryAfterHeaderValue(err), test.retryAfter)
			}
		})
	}
}
