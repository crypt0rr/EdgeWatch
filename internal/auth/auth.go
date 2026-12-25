// Package auth implements the local EdgeWatch authentication surface. The
// first-run account remains the stable administrator for compatibility, while
// subsequent users authenticate through the same opaque-session machinery.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/store"
	"golang.org/x/crypto/argon2"
)

const (
	SessionCookie       = "edgewatch_session"
	SecureSessionCookie = "__Host-edgewatch_session"
	PasswordMin         = 12
	SessionTTL          = 30 * 24 * time.Hour
	IdleTTL             = store.SessionIdleTimeout
	// Session activity writes are coalesced across tabs so a user can keep a
	// session alive without turning every keypress or click into a SQLite write.
	sessionActivityTouchInterval = 5 * time.Minute
	sessionActivityWriteTimeout  = 250 * time.Millisecond

	// Argon2id parameters are kept in one place so newly-created passwords
	// and the login-time upgrade path always agree on the current work factor.
	argon2Memory     uint32 = 19 * 1024
	argon2Iterations uint32 = 2
	argon2Threads    uint32 = 1
	argon2KeyLength  uint32 = 32

	authFailureWindow    = 5 * time.Minute
	authFailureThreshold = 5
	// The source bucket is a backstop for high-volume abuse, not the primary
	// login lockout: a reverse proxy or SSH tunnel may legitimately carry many
	// administrators' requests. Logins through a shared loopback peer use one
	// short source-wide cooldown instead of the normal hard lockout, keeping
	// responses independent of whether a submitted account exists.
	authSourceFailureThreshold = 100
	authBlockDuration          = 5 * time.Minute
	// A shared loopback peer cannot safely receive a hard source lockout. This
	// short source-wide cooldown bounds guesses without making any account
	// unavailable for five minutes or revealing whether a username exists.
	// The shared address of a trusted proxy that names no client, on a listener
	// that is not loopback, gets the same cooldown; see sharedProxy.
	authSharedLoopbackRetryDelay = 2 * time.Second
	// The limiter is process-local by design, but it must remain bounded when
	// an attacker rotates source addresses. Keys are evicted from a bounded
	// activity sample once this ceiling is reached.
	authLimiterMaxEntries = 4096
	// authLimiterSweepInterval amortizes cleanup of attacker-controlled maps;
	// each decision still checks its own timestamps before admitting a request.
	authLimiterSweepInterval = time.Second
	// authLimiterEvictionSample bounds the work performed when a failure bucket
	// map is full. The oldest observed key is evicted from a small map sample.
	authLimiterEvictionSample = 16
	// Argon2id deliberately uses a meaningful memory cost. Keep the number of
	// requests that may enter the work factor bounded so a burst of invalid
	// credentials cannot exhaust the daemon's memory or CPU. A short queue
	// timeout gives callers a deterministic 429 instead of admitting unbounded
	// work while still allowing normal bursts to drain.
	authArgon2MaxConcurrent   = 4
	authArgon2QueueTimeout    = 250 * time.Millisecond
	authArgon2QueueRetryDelay = 2 * time.Second
	// A refused sign-in hands its rate-limit record to a background write, so
	// the refusal never waits for the audit writer. Each scope's record is
	// written at most once per window, and this bounds the records waiting
	// for the writer at once; one that finds no room is not written.
	rateLimitRecordsPending = 64
	// Every account with TOTP has a budget of wrong one-time and recovery
	// codes of its own, whichever clients send them, since the client
	// budgets bound only what one address can try. After the threshold of
	// wrong codes within the window, the account's codes are not checked
	// for a lockout that starts at the base length and doubles with each
	// further lockout, up to the maximum. The long window bounds a caller
	// that paces its guesses below the threshold: once the threshold is
	// reached, each further wrong code within the window starts the next
	// lockout. See admitSecondFactor.
	secondFactorFailureThreshold = 10
	secondFactorFailureWindow    = 24 * time.Hour
	secondFactorLockoutBase      = 15 * time.Minute
	secondFactorLockoutMax       = 4 * time.Hour
	// defaultIPv6RateLimitPrefix is the prefix length by which the rate
	// limits group IPv6 client addresses when none is configured: one /64 is
	// the usual allocation of a single site or host, so its addresses share
	// one budget.
	defaultIPv6RateLimitPrefix = 64
	// oversizedLoginIdentity is the limiter identity of every sign-in with
	// a username longer than store.MaxUsernameBytes. No account can have
	// such a name, so they share one identity, and the limiter keeps no
	// copy of the submitted name. A username cannot contain a control
	// character, so the identity names no account either.
	oversizedLoginIdentity = "\x00oversized"
)

var ErrRateLimited = errors.New("too many authentication attempts; try again later")

type retryAfterRateLimit struct {
	delay time.Duration
}

func (e *retryAfterRateLimit) Error() string { return ErrRateLimited.Error() }

func (e *retryAfterRateLimit) Is(target error) bool { return target == ErrRateLimited }

// RetryAfterHeaderValue returns the shared-loopback cooldown when applicable,
// or the normal hard-lockout duration for other rate-limit errors.
func RetryAfterHeaderValue(err error) string {
	var limited *retryAfterRateLimit
	if errors.As(err, &limited) && limited.delay > 0 {
		seconds := int((limited.delay-1)/time.Second) + 1
		return strconv.Itoa(seconds)
	}
	return strconv.Itoa(int(authBlockDuration / time.Second))
}

// dummyPasswordHash is used for unknown and disabled accounts so an invalid
// login spends the same Argon2id work regardless of whether the username is
// present. It is generated once with the same parameters as real passwords,
// when the first Manager is created, so that the first invalid login costs no
// more than later ones. A process that never checks a password, such as each
// scanner process that starts through the sandbox-exec command, does not
// spend that work.
var dummyPasswordHash = sync.OnceValue(func() string {
	hash, err := PasswordHash("edgewatch-invalid-login-sentinel")
	if err != nil {
		panic(fmt.Sprintf("create authentication timing sentinel: %v", err))
	}
	return hash
})

const (
	forwardedHeaderXForwardedFor = "x-forwarded-for"
	forwardedHeaderForwarded     = "forwarded"
	forwardedHeaderNone          = "none"
)

type Manager struct {
	Store *store.Store
	Now   func() time.Time

	mu           sync.Mutex
	forwardingMu sync.Mutex
	forwarding   atomic.Pointer[forwardingConfig]
	// fails and blocked are the source-address backstop. Scoped authentication
	// paths use the account maps below so different operations and accounts
	// do not share a lockout bucket. The login-client maps hold the sign-in
	// budget of each client that has its own address.
	fails                 map[string][]time.Time
	blocked               map[string]time.Time
	accountFails          map[string][]time.Time
	accountBlocked        map[string]time.Time
	accountSignInFailures map[string]*accountSignInFailureState
	accountFailureClaim   uint64
	loginClientFails      map[string][]time.Time
	loginClientBlocked    map[string]time.Time
	sourceInFlight        map[string]int
	accountInFlight       map[string]int
	loginClientInFlight   map[string]int
	lastLimiterSweep      time.Time
	rateAudit             map[string]time.Time
	// secondFactor holds each account's wrong one-time and recovery codes,
	// by account ID, whatever their source; see admitSecondFactor.
	secondFactor map[string]*secondFactorState
	// ipv6Prefix is the prefix length by which the rate limits group IPv6
	// client addresses; zero is defaultIPv6RateLimitPrefix.
	ipv6Prefix int
	// activityWriteTimeout replaces sessionActivityWriteTimeout when it is set,
	// so that a test does not depend on a fast disk.
	activityWriteTimeout time.Duration
	argon2Sem            chan struct{}
	// rateRecordSlots bounds authentication audit writes in the background.
	// rateRecordsPending counts accepted writes for both wait methods, and
	// rateRecordsIdle is closed once that count returns to zero.
	rateRecordSlots      chan struct{}
	rateRecordsPending   int
	rateRecordsIdle      chan struct{}
	authAuditQueueClosed bool
	// untrustedProxy is the latest request from an untrusted proxy that
	// NoteForwarding saw, and untrustedProxyLogged when it last asked for
	// the warning to be logged.
	untrustedProxy       UntrustedProxy
	untrustedProxyLogged time.Time
	// remotePeers holds the peers that SetRemoteListener recorded, and is nil
	// for a loopback listener.
	remotePeers atomic.Pointer[[]netip.Addr]
}

type forwardingConfig struct {
	trusted []*net.IPNet
	header  string
}

var defaultForwardingConfig = &forwardingConfig{header: forwardedHeaderXForwardedFor}

const (
	// untrustedProxyLogInterval is how often NoteForwarding asks for the
	// warning about an untrusted proxy to be logged while its requests keep
	// arriving.
	untrustedProxyLogInterval = time.Hour
	// untrustedProxyNoticeTTL is how long UntrustedProxy reports the latest
	// untrusted proxy after its last request.
	untrustedProxyNoticeTTL = 24 * time.Hour
)

// UntrustedProxy describes the latest request that came through a proxy
// that EdgeWatch does not trust: a proxy that is not in web.trusted_proxies
// but forwarded the request for another client. That is a directly
// connected peer that sends a client-address forwarding header, whether it
// is a proxy on the host, which connects from a loopback address, or not,
// or, behind trusted proxies, the address at which the forwarding chain
// leaves them when the chain names a client to its left, such as a proxy on
// another host in front of the trusted proxy on the host. Every client
// behind such a proxy has the proxy's address, so they share its sign-in
// limits, the limits of the setups and activation, and its audit address.
type UntrustedProxy struct {
	Peer       string    `json:"peer"`
	Header     string    `json:"header"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

// NoteForwarding records the request when it comes through an untrusted
// proxy, as UntrustedProxy describes it. It returns the proxy, and whether
// the warning about it is to be logged now, at most once per
// untrustedProxyLogInterval. A request without a forwarding header, a
// trusted proxy's request whose chain ends at the client's own address or
// at a trusted proxy, and a request whose peer is not an IP address are not
// recorded. A client can send a forwarding header itself, so the proxy may
// be a client's own address: the record only asks the operator to check the
// proxy configuration, and never changes a client's identity.
func (m *Manager) NoteForwarding(request *http.Request) (UntrustedProxy, bool) {
	if m == nil || request == nil {
		return UntrustedProxy{}, false
	}
	peer := net.ParseIP(strings.TrimSpace(limiterKey(requestRemote(request))))
	if peer == nil {
		return UntrustedProxy{}, false
	}
	policy := m.forwardingPolicy()
	proxy, header := peer, ""
	if !ipInNetworks(peer, policy.trusted) {
		switch {
		case strings.TrimSpace(request.Header.Get("X-Forwarded-For")) != "":
			header = "X-Forwarded-For"
		case strings.TrimSpace(request.Header.Get("Forwarded")) != "":
			header = "Forwarded"
		default:
			return UntrustedProxy{}, false
		}
	} else {
		client, forwarder := walkForwardedChain(peer, m.forwardedChain(request, policy.header), policy.trusted)
		if !forwarder {
			return UntrustedProxy{}, false
		}
		proxy, header = client, "X-Forwarded-For"
		if policy.header == forwardedHeaderForwarded {
			header = "Forwarded"
		}
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.untrustedProxy = UntrustedProxy{Peer: proxy.String(), Header: header, LastSeenAt: now}
	if !m.untrustedProxyLogged.IsZero() && now.Sub(m.untrustedProxyLogged) < untrustedProxyLogInterval {
		return m.untrustedProxy, false
	}
	m.untrustedProxyLogged = now
	return m.untrustedProxy, true
}

// UntrustedProxy returns the latest untrusted proxy that NoteForwarding
// recorded, when its last request is less than untrustedProxyNoticeTTL old.
func (m *Manager) UntrustedProxy() (UntrustedProxy, bool) {
	if m == nil {
		return UntrustedProxy{}, false
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.untrustedProxy.Peer == "" || now.Sub(m.untrustedProxy.LastSeenAt) >= untrustedProxyNoticeTTL {
		return UntrustedProxy{}, false
	}
	return m.untrustedProxy, true
}

func NewManager(s *store.Store) *Manager {
	dummyPasswordHash()
	manager := &Manager{
		Store: s, Now: time.Now,
		fails: map[string][]time.Time{}, blocked: map[string]time.Time{},
		accountFails: map[string][]time.Time{}, accountBlocked: map[string]time.Time{},
		accountSignInFailures: map[string]*accountSignInFailureState{},
		loginClientFails:      map[string][]time.Time{}, loginClientBlocked: map[string]time.Time{},
		sourceInFlight: map[string]int{}, accountInFlight: map[string]int{}, loginClientInFlight: map[string]int{},
		rateAudit: map[string]time.Time{}, secondFactor: map[string]*secondFactorState{}, argon2Sem: make(chan struct{}, authArgon2MaxConcurrent),
		rateRecordSlots: make(chan struct{}, rateLimitRecordsPending),
	}
	manager.forwarding.Store(&forwardingConfig{header: forwardedHeaderXForwardedFor})
	return manager
}

// withArgon2 admits one password hash/verification operation to the bounded
// authentication work pool. The callback runs while holding the slot and the
// slot is always released before returning. A caller that cannot enter within
// the short queue window receives a short-lived typed rate-limit error, so it
// is not mistaken for an authentication-budget lockout by HTTP handlers.
func (m *Manager) withArgon2(ctx context.Context, fn func() error) error {
	m.mu.Lock()
	if m.argon2Sem == nil {
		m.argon2Sem = make(chan struct{}, authArgon2MaxConcurrent)
	}
	sem := m.argon2Sem
	m.mu.Unlock()

	timer := time.NewTimer(authArgon2QueueTimeout)
	defer timer.Stop()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
		return fn()
	case <-ctx.Done():
		return &retryAfterRateLimit{delay: authArgon2QueueRetryDelay}
	case <-timer.C:
		return &retryAfterRateLimit{delay: authArgon2QueueRetryDelay}
	}
}

// SetTrustedProxies enables forwarding-header processing for the explicitly
// configured proxy networks. An empty list keeps the secure default: all
// forwarding headers are ignored and the directly connected peer is used.
func (m *Manager) SetTrustedProxies(values []string) error {
	networks := make([]*net.IPNet, 0, len(values))
	for index, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			return fmt.Errorf("trusted proxy %d is empty", index)
		}
		if ip := net.ParseIP(value); ip != nil {
			bits := 128
			if ip.To4() != nil {
				ip = ip.To4()
				bits = 32
			}
			networks = append(networks, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return fmt.Errorf("trusted proxy %d is not an IP address or CIDR: %q", index, raw)
		}
		networks = append(networks, network)
	}
	m.forwardingMu.Lock()
	current := m.currentForwardingConfig()
	m.forwarding.Store(&forwardingConfig{trusted: networks, header: current.header})
	m.forwardingMu.Unlock()
	return nil
}

// SetForwardedHeader selects the single forwarding header trusted proxies use
// to report the original client address. Headers are never merged because a
// proxy that appends one convention while a client controls another could
// otherwise let the client choose its rate-limit and audit identity.
func (m *Manager) SetForwardedHeader(value string) error {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		value = forwardedHeaderXForwardedFor
	}
	switch value {
	case forwardedHeaderXForwardedFor, forwardedHeaderForwarded, forwardedHeaderNone:
	default:
		return fmt.Errorf("forwarded header must be one of %q, %q, or %q", forwardedHeaderXForwardedFor, forwardedHeaderForwarded, forwardedHeaderNone)
	}
	m.forwardingMu.Lock()
	current := m.currentForwardingConfig()
	m.forwarding.Store(&forwardingConfig{trusted: current.trusted, header: value})
	m.forwardingMu.Unlock()
	return nil
}

// SetIPv6RateLimitPrefix sets the prefix length by which the rate limits
// group IPv6 client addresses: every address in one such network is one
// client for the sign-in, setup, activation, and confirmation limits, and
// for the anonymous limits of the web server. 128 counts each address on
// its own. Audit records and the untrusted-proxy notice keep the full
// address.
func (m *Manager) SetIPv6RateLimitPrefix(bits int) error {
	if bits < 1 || bits > 128 {
		return fmt.Errorf("IPv6 rate-limit prefix must be between 1 and 128, not %d", bits)
	}
	m.mu.Lock()
	m.ipv6Prefix = bits
	m.mu.Unlock()
	return nil
}

// RateLimitIdentity returns the client identity under which the rate limits
// count the request: the address that ClientIP resolves, with an IPv6
// address other than loopback replaced by its network of the configured
// prefix length, so that a client cannot gain budgets by rotating the
// addresses of its own network. A loopback address stays as it is, and so does
// the address of a proxy that named no client, because the limits recognize a
// shared peer by it; see sharedProxy.
func (m *Manager) RateLimitIdentity(request *http.Request) string {
	client := limiterKey(m.ClientIP(request))
	ip := net.ParseIP(client)
	if ip == nil || ip.To4() != nil || ip.IsLoopback() || m.sharedProxy(ip) {
		return client
	}
	m.mu.Lock()
	bits := m.ipv6Prefix
	m.mu.Unlock()
	if bits == 0 {
		bits = defaultIPv6RateLimitPrefix
	}
	if bits >= 128 {
		return ip.String()
	}
	mask := net.CIDRMask(bits, 128)
	return (&net.IPNet{IP: ip.Mask(mask), Mask: mask}).String()
}

// SetRemoteListener records that the web server listens on an address that is
// not loopback, where only loopback and peers, the addresses of
// web.allowed_peers, connect. Two rules then apply to requests from such a peer.
// The session cookie is always Secure, whatever Host the peer sends, because
// plain HTTP is only for loopback. And when the peer is a trusted proxy that
// names no client, its clients share its address, so they get the limits of a
// shared loopback peer; see sharedProxy.
func (m *Manager) SetRemoteListener(peers []netip.Addr) {
	peers = slices.Clone(peers)
	m.remotePeers.Store(&peers)
}

// sharedProxy reports whether a resolved client address is the address of a
// trusted proxy of a listener that is not loopback. The forwarding chain then
// named no client, because the proxy sent no usable address or itself sees every
// client as one address, so all of them share this one. A hard block of the
// address would let any of them lock out the others.
//
// Only an address that the operator listed exactly counts: a trusted peer, or a
// trusted proxy given as one address. A client whose address merely lies in a
// trusted network keeps its own hard limits when the proxy overwrites the
// forwarding header, and an IPv6 client there cannot gain budgets by rotating its
// addresses. A loopback listener keeps the hard limits for every address that is
// not loopback.
func (m *Manager) sharedProxy(ip net.IP) bool {
	if m == nil {
		return false
	}
	peers := m.remotePeers.Load()
	if peers == nil {
		return false
	}
	trusted := m.forwardingPolicy().trusted
	addr, _ := netip.AddrFromSlice(ip)
	if slices.Contains(*peers, addr.Unmap()) {
		return ipInNetworks(ip, trusted)
	}
	return slices.ContainsFunc(trusted, func(network *net.IPNet) bool {
		ones, bits := network.Mask.Size()
		return ones == bits && network.Contains(ip)
	})
}

// IsTrustedProxy reports whether the directly connected peer belongs to the
// explicitly configured proxy networks. It is intentionally limited to the
// peer address and never considers forwarded headers; callers can therefore
// use it as the gate before trusting another proxy-controlled header.
func (m *Manager) IsTrustedProxy(request *http.Request) bool {
	if m == nil || request == nil {
		return false
	}
	peer := net.ParseIP(strings.TrimSpace(limiterKey(requestRemote(request))))
	if peer == nil {
		return false
	}
	return ipInNetworks(peer, m.forwardingPolicy().trusted)
}

// TrustedForwardedHTTPS reports whether the request comes directly from a
// configured proxy that says the browser used HTTPS. The protocol headers of
// any other peer are ignored.
func (m *Manager) TrustedForwardedHTTPS(request *http.Request) bool {
	return m.IsTrustedProxy(request) && forwardedRequestIsHTTPS(request)
}

// SessionCookieSecure reports whether a request should use the Secure session
// cookie name. Forwarded protocol headers affect this decision only when the
// request came directly from a configured proxy. On a listener that is not
// loopback, only a loopback peer may do without it; see SetRemoteListener.
func (m *Manager) SessionCookieSecure(request *http.Request) bool {
	if m != nil && m.remotePeers.Load() != nil {
		if peer := net.ParseIP(limiterKey(requestRemote(request))); peer == nil || !peer.IsLoopback() {
			return true
		}
	}
	return SessionCookieSecure(request, m.TrustedForwardedHTTPS(request))
}

// SessionCookieSecure reports whether a request is secure based on its TLS
// state, URL scheme, or host. trustedForwardedTLS must only be true after the
// direct peer has been verified as a trusted proxy.
func SessionCookieSecure(request *http.Request, trustedForwardedTLS bool) bool {
	if request == nil {
		return true
	}
	if trustedForwardedTLS || request.TLS != nil || (request.URL != nil && strings.EqualFold(strings.TrimSpace(request.URL.Scheme), "https")) {
		return true
	}
	host := strings.TrimSpace(request.Host)
	if host == "" && request.URL != nil {
		host = strings.TrimSpace(request.URL.Host)
	}
	host = sessionCookieHostName(host)
	if host == "" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return false
	}
	return true
}

// SessionCookieFromRequest accepts exactly one cookie using the name
// appropriate for the request's transport. Duplicate cookies of that active
// name are ambiguous and rejected; the other transport's name is ignored.
func SessionCookieFromRequest(request *http.Request, secure bool) (*http.Cookie, bool) {
	if request == nil {
		return nil, false
	}
	want := SessionCookie
	if secure {
		want = SecureSessionCookie
	}
	var found *http.Cookie
	for _, cookie := range request.Cookies() {
		if cookie.Name != want {
			continue
		}
		if found != nil || cookie.Value == "" {
			return nil, false
		}
		found = cookie
	}
	return found, found != nil
}

func sessionCookieHostName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	}
	return strings.TrimSuffix(strings.ToLower(raw), ".")
}

// forwardedRequestIsHTTPS recognizes the two common proxy protocol headers.
// The caller must first prove that the direct peer is trusted; parsing these
// headers alone would let a client manufacture a Secure cookie decision.
func forwardedRequestIsHTTPS(request *http.Request) bool {
	if request == nil {
		return false
	}
	for _, value := range request.Header.Values("X-Forwarded-Proto") {
		for _, protocol := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(protocol), "https") {
				return true
			}
		}
	}
	for _, value := range request.Header.Values("Forwarded") {
		for _, element := range strings.Split(value, ",") {
			for _, parameter := range strings.Split(element, ";") {
				key, raw, ok := strings.Cut(strings.TrimSpace(parameter), "=")
				if !ok || !strings.EqualFold(key, "proto") {
					continue
				}
				if strings.EqualFold(strings.Trim(strings.TrimSpace(raw), `"`), "https") {
					return true
				}
			}
		}
	}
	return false
}

// ClientIP resolves the client address of the request for audit records;
// the rate limits group it with RateLimitIdentity.
// Forwarding headers are considered only when the directly connected peer is
// in the configured trusted-proxy set. The chain is walked from right to left
// and stops at the first untrusted hop, preventing clients from spoofing an
// address through an untrusted connection.
func (m *Manager) ClientIP(request *http.Request) string {
	remote := limiterKey(requestRemote(request))
	peer := net.ParseIP(strings.TrimSpace(remote))
	if peer == nil {
		return remote
	}
	policy := m.forwardingPolicy()
	if !ipInNetworks(peer, policy.trusted) {
		return peer.String()
	}
	client, _ := walkForwardedChain(peer, m.forwardedChain(request, policy.header), policy.trusted)
	return client.String()
}

// currentForwardingConfig is used only while forwardingMu is held. The
// published config is immutable, so request lookups can read it atomically.
func (m *Manager) currentForwardingConfig() *forwardingConfig {
	if m != nil {
		if current := m.forwarding.Load(); current != nil {
			return current
		}
	}
	return defaultForwardingConfig
}

// forwardingPolicy returns the immutable trusted-proxy policy without taking
// the authentication limiter mutex or copying its network list on requests.
func (m *Manager) forwardingPolicy() *forwardingConfig {
	if m == nil {
		return defaultForwardingConfig
	}
	return m.currentForwardingConfig()
}

// walkForwardedChain resolves the client address of a request whose
// directly connected peer is a trusted proxy, from the forwarded addresses
// that the trusted proxies appended, the nearest last. It walks the chain
// from right to left and stops at the first address that is not a trusted
// proxy, or at a hop that cannot be read. forwarder reports whether the
// walk stopped at an address that is not trusted while the chain has
// entries to its left: that address forwarded the request for another
// client, so it is a proxy that EdgeWatch does not trust. The address
// itself comes from a trusted proxy, but whether entries to its left exist
// is up to the client, so it only feeds the untrusted-proxy notice, never
// the client identity.
func walkForwardedChain(peer net.IP, candidates []string, trusted []*net.IPNet) (client net.IP, forwarder bool) {
	current := peer
	for index := len(candidates) - 1; index >= 0; index-- {
		if !ipInNetworks(current, trusted) {
			return current, true
		}
		parsed := net.ParseIP(candidates[index])
		if parsed == nil {
			break
		}
		current = parsed
	}
	return current, false
}

func ipInNetworks(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// forwardedChain returns the forwarded addresses of a request, the candidates of
// walkForwardedChain, which cannot read an address with an IPv6 zone. On a
// listener that is not loopback it leaves the zone out, because a client that
// the proxy names with one would otherwise count as a client that the proxy did
// not name, and get the short cooldown of sharedProxy instead of its own limits.
func (m *Manager) forwardedChain(request *http.Request, header string) []string {
	candidates := forwardedCandidatesFor(request, header)
	if m != nil && m.remotePeers.Load() != nil {
		for index, candidate := range candidates {
			candidates[index], _, _ = strings.Cut(candidate, "%")
		}
	}
	return candidates
}

func forwardedCandidates(request *http.Request) []string {
	return forwardedCandidatesFor(request, forwardedHeaderXForwardedFor)
}

func forwardedCandidatesFor(request *http.Request, header string) []string {
	if request == nil {
		return nil
	}
	// Parse only the configured convention; an alternate header must not
	// override or suppress the trusted proxy's selected client identity.
	if values := request.Header.Values("Forwarded"); len(values) > 0 && strings.EqualFold(header, forwardedHeaderForwarded) {
		var candidates []string
		for _, value := range values {
			for _, element := range strings.Split(value, ",") {
				// A proxy that appends to a header it did not receive starts it
				// with an empty element. That is no hop in front of the first
				// one, so it must not make the client look like a proxy.
				if len(candidates) == 0 && strings.TrimSpace(element) == "" {
					continue
				}
				candidates = append(candidates, forwardedElementAddress(element))
			}
		}
		return candidates
	}
	if values := request.Header.Values("X-Forwarded-For"); len(values) > 0 && strings.EqualFold(header, forwardedHeaderXForwardedFor) {
		var candidates []string
		for _, value := range values {
			for _, item := range strings.Split(value, ",") {
				// Keep an empty sentinel for malformed hops. Dropping an invalid
				// middle value could make an untrusted client look adjacent to a
				// trusted proxy and would weaken the chain validation.
				candidates = append(candidates, parseForwardedAddress(item))
			}
		}
		return candidates
	}
	return nil
}

// forwardedElementAddress returns the address in the "for" parameter of one
// element of the Forwarded header. An element without that parameter, which RFC
// 7239 allows, is a hop that names no address, so it is "" and keeps its place
// in the chain, like a malformed hop of X-Forwarded-For.
func forwardedElementAddress(element string) string {
	for _, parameter := range strings.Split(element, ";") {
		if key, raw, ok := strings.Cut(strings.TrimSpace(parameter), "="); ok && strings.EqualFold(key, "for") {
			return parseForwardedAddress(raw)
		}
	}
	return ""
}

// parseForwardedAddress returns the address of one hop, with its IPv6 zone if it
// has one, or "" when the hop names no address.
func parseForwardedAddress(raw string) string {
	value := strings.Trim(strings.TrimSpace(raw), `"`)
	if value == "" || value == "unknown" || strings.HasPrefix(value, "_") {
		return ""
	}
	if address := canonicalAddress(value); address != "" {
		return address
	}
	if strings.HasPrefix(value, "[") {
		if end := strings.IndexByte(value, ']'); end > 1 {
			if address := canonicalAddress(value[1:end]); address != "" {
				return address
			}
		}
	}
	if host, _, err := netSplitHostPort(value); err == nil {
		return canonicalAddress(strings.Trim(host, "[]"))
	}
	return ""
}

func canonicalAddress(raw string) string {
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	// net.ParseIP accepts no zone.
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.String()
	}
	return ""
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// NewOpaqueToken returns a URL-safe one-time token and its SHA-256 digest.
// Callers persist only the digest; the clear token is returned once to the
// administrator or activation flow.
func NewOpaqueToken() (string, string, error) {
	raw, err := randomBytes(32)
	if err != nil {
		return "", "", err
	}
	plain := base64.RawURLEncoding.EncodeToString(raw)
	return plain, digest(plain), nil
}

func digest(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

func (m *Manager) EnsureSetupToken(ctx context.Context) (string, error) {
	configured, err := m.Store.Platform().HasAdministrator(ctx)
	if err != nil {
		return "", err
	}
	if configured {
		return "", nil
	}
	if token, err := m.Store.Platform().GetSetupToken(ctx); err == nil && !token.Used && m.now().Before(token.ExpiresAt) {
		// The clear token is intentionally only emitted when generated. It is
		// never persisted or returned by the API.
		return "", nil
	}
	raw, err := randomBytes(32)
	if err != nil {
		return "", err
	}
	plain := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	now := m.now()
	if err := m.Store.Platform().PutSetupTokenAt(ctx, digest(plain), now.Add(15*time.Minute), now); err != nil {
		return "", err
	}
	return plain, nil
}

// ReissueSetupToken creates a fresh setup token for a clean installation. The
// store performs the administrator-exists check, persists the issue time for a
// cross-process rate limit, and records an opaque audit event.
func (m *Manager) ReissueSetupToken(ctx context.Context) (string, error) {
	configured, err := m.Store.Platform().HasAdministrator(ctx)
	if err != nil {
		return "", err
	}
	if configured {
		return "", errors.New("administrator is already configured")
	}
	raw, err := randomBytes(32)
	if err != nil {
		return "", err
	}
	plain := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	now := m.now()
	if err := m.Store.Platform().ReissueSetupToken(ctx, digest(plain), now.Add(15*time.Minute), now); err != nil {
		return "", err
	}
	return plain, nil
}

func PasswordHash(password string) (string, error) {
	if utf8.RuneCountInString(password) < PasswordMin {
		return "", fmt.Errorf("password must be at least %d characters", PasswordMin)
	}
	salt, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argon2Iterations, argon2Memory, uint8(argon2Threads), argon2KeyLength)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$ew$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argon2Memory, argon2Iterations, argon2Threads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

func passwordHashParameters(encoded string) (memory, iterations, threads uint32, salt, expected []byte, ok bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 7 || parts[1] != "ew" || parts[2] != "argon2id" || parts[3] != "v=19" {
		return 0, 0, 0, nil, nil, false
	}
	if _, err := fmt.Sscanf(parts[4], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil || memory < 8*threads || memory > 1024*1024 || iterations == 0 || iterations > 10 || threads == 0 || threads > 32 {
		return 0, 0, 0, nil, nil, false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[5])
	expected, err2 := base64.RawStdEncoding.DecodeString(parts[6])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(expected) == 0 {
		return 0, 0, 0, nil, nil, false
	}
	return memory, iterations, threads, salt, expected, true
}

func VerifyPassword(encoded, password string) bool {
	memory, iterations, threads, salt, expected, ok := passwordHashParameters(encoded)
	if !ok {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(threads), uint32(len(expected)))
	return hmac.Equal(actual, expected)
}

// passwordHashNeedsRehash reports whether a valid hash uses a weaker Argon2id
// work factor than the current policy. A malformed hash is not considered an
// upgrade candidate because VerifyPassword will reject it first.
func passwordHashNeedsRehash(encoded string) bool {
	memory, iterations, threads, _, expected, ok := passwordHashParameters(encoded)
	if !ok {
		return false
	}
	return memory < argon2Memory || iterations < argon2Iterations || threads < argon2Threads || uint32(len(expected)) < argon2KeyLength
}

func (m *Manager) Setup(ctx context.Context, token, password string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("setup token is required")
	}
	hash, err := PasswordHash(password)
	if err != nil {
		return err
	}
	now := m.now()
	return m.Store.Platform().CompleteSetup(ctx, digest(token), store.Admin{Username: "admin", PasswordHash: hash, CreatedAt: now, UpdatedAt: now}, now)
}

// SetupRequest applies the same short-lived per-client failure budget as
// login. The non-HTTP Setup method remains available to trusted callers and
// tests, while the web endpoint should use this wrapper.
func (m *Manager) SetupRequest(ctx context.Context, request *http.Request, token, password string) error {
	// The token is normalized once, so the check and the redemption below
	// use the same token.
	token = strings.TrimSpace(token)
	source := m.sourceScopeFor(request, "setup")
	account := "setup:" + digest(token)
	if !m.allowScoped(source, account) {
		m.auditRateLimit(ctx, "setup", request)
		return m.rateLimitError(source, account)
	}
	defer m.releaseScoped(source, account)
	usable, checkErr := m.Store.Platform().SetupTokenUsable(ctx, digest(token), m.now())
	if checkErr != nil {
		m.auditAuthFailure(ctx, "auth.setup_failed", "setup", request)
		return errors.New("administrator setup could not be completed")
	}
	if !usable {
		m.failedScoped(source, account, "")
		m.auditAuthFailure(ctx, "auth.setup_failed", "setup", request)
		return errors.New("administrator setup could not be completed")
	}
	var setupErr error
	if err := m.withArgon2(ctx, func() error {
		setupErr = m.Setup(ctx, token, password)
		return setupErr
	}); err != nil {
		if errors.Is(err, ErrRateLimited) {
			m.auditRateLimit(ctx, "setup", request)
			return err
		}
		// withArgon2 only returns the callback error after releasing the
		// semaphore, so preserve the existing setup failure accounting below.
		setupErr = err
	}
	if setupErr != nil {
		m.failedScoped(source, account, "")
		m.auditAuthFailure(ctx, "auth.setup_failed", "setup", request)
		return setupErr
	}
	m.clearScoped(source, account)
	return nil
}

// ActivateRequest protects one-time user activation/password-reset links with
// the same per-source failure budget as setup and login. The token digest and
// Argon2id hash are handled inside the store transaction; a failed attempt
// never consumes the invite. On success it returns the activated user's ID so
// the caller can close live-update streams opened with the sessions that the
// activation revoked.
//
// The records of a failed redemption, and of a refusal, belong where the
// successful redemption's record does, see activationScope.
func (m *Manager) ActivateRequest(ctx context.Context, request *http.Request, token, password string) (string, error) {
	// The token is normalized once, so the check and the redemption below
	// use the same token.
	token = strings.TrimSpace(token)
	source := m.sourceScopeFor(request, "activation")
	account := "activation:" + digest(token)
	if !m.allowScoped(source, account) {
		// The refusal checks no password, but its record needs the link's
		// scope: one indexed read of the token's hash, for every token alike.
		link, _ := m.Store.CheckActivationToken(ctx, digest(token), m.now())
		m.auditActivationRateLimit(ctx, link, request)
		return "", m.rateLimitError(source, account)
	}
	defer m.releaseScoped(source, account)
	link, checkErr := m.Store.CheckActivationToken(ctx, digest(token), m.now())
	if checkErr != nil {
		m.auditActivationFailure(ctx, store.ActivationLink{}, request)
		return "", errors.New("activation could not be completed")
	}
	if !link.Usable {
		m.failedScoped(source, account, "")
		m.auditActivationFailure(ctx, link, request)
		return "", errors.New("activation could not be completed")
	}
	var hash string
	if err := m.withArgon2(ctx, func() error {
		var hashErr error
		hash, hashErr = PasswordHash(password)
		return hashErr
	}); err != nil {
		if errors.Is(err, ErrRateLimited) {
			m.auditActivationRateLimit(ctx, link, request)
			return "", err
		}
		m.failedScoped(source, account, "")
		m.auditActivationFailure(ctx, link, request)
		return "", err
	}
	now := m.now()
	activated, err := m.Store.ActivateUser(ctx, digest(token), hash, now, store.AuditEntry{Action: "user.activated", Detail: "user account activated"})
	if err != nil {
		m.failedScoped(source, account, "")
		m.auditActivationFailure(ctx, link, request)
		return "", err
	}
	m.clearScoped(source, account)
	return activated.ID, nil
}

// LoginAs authenticates any enabled EdgeWatch user.
func (m *Manager) LoginAs(ctx context.Context, request *http.Request, username, password, otp, recovery string) (string, store.User, error) {
	identity := normalizeLoginIdentity(username)
	source := m.sourceScopeFor(request, "login")
	account := loginAccount(identity)
	if !m.allowScoped(source, account) {
		m.auditLoginRateLimit(ctx, identity, request)
		return "", store.User{}, m.rateLimitError(source, account)
	}
	defer m.releaseScoped(source, account)
	// A client with its own address has one sign-in budget for every
	// username. Each failed sign-in costs it the same, whether no account
	// has the username, the account is disabled or its unit is not active,
	// or the password, one-time code or recovery code is wrong. The attempts
	// the client has left, and the moment it is throttled, therefore do not
	// depend on which names exist, and rotating names gains nothing.
	// Admission to the budget is decided, and reserved, before the username
	// is looked up, and the reservation is held until the answer is known,
	// for every name alike. Once the client has used the budget, every
	// sign-in from it is refused until the block ends, and the refusal checks
	// no password. The per-account buckets, which are kept per client too,
	// still count each account's own failures. A shared loopback peer uses
	// the source-wide cooldown instead.
	loginClient := ""
	if !m.sharedLoopbackSource(source, account) {
		loginClient = "login-client:" + strings.TrimPrefix(source, "source:")
		if !m.allowLoginClient(loginClient) {
			m.auditLoginRateLimit(ctx, identity, request)
			return "", store.User{}, ErrRateLimited
		}
		defer m.releaseLoginClient(loginClient)
	}
	// Only a users row can sign in. Schema 52 retired the legacy admins row,
	// so the original administrator is the users row with LegacyAdminUserID.
	// A failed sign-in is recorded after its password check, for every kind
	// of failure alike, so a sign-in that the password-check queue refuses
	// checked no password and costs no budget, whatever the name.
	user, err := m.Store.GetUserByUsername(ctx, identity)
	if err != nil {
		// A username that no account has gets the same password check as a
		// disabled account, so the answer costs the same.
		if err := m.withArgon2(ctx, func() error {
			_ = VerifyPassword(dummyPasswordHash(), password)
			return nil
		}); err != nil {
			if errors.Is(err, ErrRateLimited) {
				m.auditLoginRateLimit(ctx, identity, request)
			}
			return "", store.User{}, err
		}
		m.failedScoped(source, account, loginClient)
		m.auditUnknownAccountFailure(ctx, "auth.login_failed", identity, request)
		return "", store.User{}, errors.New("invalid credentials")
	}
	if !user.Enabled {
		// Keep disabled accounts indistinguishable from unknown usernames. This
		// prevents the login endpoint from becoming an account-enumeration oracle
		// while the administration UI can still show the disabled state.
		if err := m.withArgon2(ctx, func() error {
			_ = VerifyPassword(dummyPasswordHash(), password)
			return nil
		}); err != nil {
			if errors.Is(err, ErrRateLimited) {
				m.auditLoginRateLimit(ctx, identity, request)
			}
			return "", user, err
		}
		m.failedScoped(source, account, loginClient)
		m.auditAccountFailure(ctx, "auth.login_failed", identity, user, request)
		return "", user, errors.New("invalid credentials")
	}
	var passwordValid bool
	if err := m.withArgon2(ctx, func() error {
		passwordValid = VerifyPassword(user.PasswordHash, password)
		return nil
	}); err != nil {
		if errors.Is(err, ErrRateLimited) {
			m.auditLoginRateLimit(ctx, identity, request)
		}
		return "", user, err
	}
	if !passwordValid {
		m.failedScoped(source, account, loginClient)
		m.auditAccountFailure(ctx, "auth.login_failed", identity, user, request)
		m.recordAccountPasswordFailure(ctx, user)
		return "", user, errors.New("invalid credentials")
	}
	// A tenant that is disabled or being deleted stops sign-in, and the
	// session insert below refuses it. The sign-in is refused here already,
	// before it spends a TOTP time step or a recovery code, so a refused
	// sign-in uses up no one-time factor and records no recovery code as
	// used. The answer is the one a wrong password gets, whatever code came
	// with it, so it does not tell the caller that the password was right.
	// The session insert checks again in its transaction, for a tenant that
	// is disabled in between.
	if err := m.Store.RequireActiveAccountTenant(ctx, user.ID); err != nil {
		if !errors.Is(err, store.ErrTenantNotActive) {
			return "", user, err
		}
		m.failedScoped(source, account, loginClient)
		m.auditAccountFailure(ctx, "auth.login_failed", identity, user, request)
		return "", user, errors.New("invalid credentials")
	}
	// The one-time factor is checked here, and spent only in the transaction
	// that creates the session: a sign-in that fails after this point, for
	// whatever reason, leaves the TOTP time step and the recovery code as
	// they were.
	factor := store.NoSignInFactor
	acceptedTOTPSecret := ""
	if user.TOTPEnabled {
		// The account's budget of wrong codes, which no client budget
		// bounds, is reached only with the right password, so a caller
		// without it can neither spend the budget nor tell whether it is
		// spent; see admitSecondFactor. A sign-in that the budget refuses
		// still checks its code, and then gets the answer of a wrong code
		// whatever the code was, so the refusal looks, costs, and takes the
		// same as a wrong code. One clock read serves the admission and the
		// code check.
		checkedAt := m.now()
		admitted := m.admitSecondFactor(user.ID, checkedAt)
		if admitted {
			defer m.releaseSecondFactor(user.ID)
		}
		valid := false
		if user.TOTPSecretError == nil {
			if step, stepValid := VerifyTOTPAtStep(user.TOTPSecret, otp, checkedAt); stepValid {
				available, availableErr := m.Store.TOTPStepAvailable(ctx, user.ID, step)
				if availableErr != nil {
					return "", user, availableErr
				}
				if available {
					valid = true
					factor.TOTPStep = step
					acceptedTOTPSecret = user.TOTPSecret
				}
			}
		}
		if !valid && recovery != "" {
			if match, matchErr := m.Store.MatchRecoveryCodeForUser(ctx, user.ID, recovery); matchErr == nil && match != "" {
				valid = true
				factor.RecoveryCodeHash = match
			}
		}
		if !admitted {
			valid, factor, acceptedTOTPSecret = false, store.NoSignInFactor, ""
		}
		if !valid {
			m.failedScoped(source, account, loginClient)
			m.auditAccountFailure(ctx, "auth.totp_failed", identity, user, request)
			if admitted {
				m.secondFactorFailed(ctx, user, request)
			}
			return "", user, errors.New("one-time code is required")
		}
	}
	// factorSpent answers a sign-in whose one-time factor another sign-in
	// spent after it was checked here, as a wrong code is answered.
	factorSpent := func() (string, store.User, error) {
		m.failedScoped(source, account, loginClient)
		m.auditAccountFailure(ctx, "auth.totp_failed", identity, user, request)
		return "", user, errors.New("one-time code is required")
	}
	// Successful logins are an opportunity to move hashes created with an
	// older, weaker Argon2id policy to the current parameters. Keep the login
	// successful if a legacy password does not meet today's minimum length; the
	// account can still be changed through the normal password-management flow.
	upgradedHash := ""
	if passwordHashNeedsRehash(user.PasswordHash) {
		if err := m.withArgon2(ctx, func() error {
			candidate, hashErr := PasswordHash(password)
			if hashErr == nil {
				upgradedHash = candidate
			}
			return hashErr
		}); err != nil && errors.Is(err, ErrRateLimited) {
			m.auditLoginRateLimit(ctx, identity, request)
			return "", user, err
		}
	}
	sessionRaw, err := randomBytes(32)
	if err != nil {
		return "", user, err
	}
	csrfRaw, err := randomBytes(32)
	if err != nil {
		return "", user, err
	}
	session := base64.RawURLEncoding.EncodeToString(sessionRaw)
	csrf := base64.RawURLEncoding.EncodeToString(csrfRaw)
	now := m.now()
	action := "user.login"
	if user.Role == store.RoleAdministrator {
		action = "admin.login"
	}
	audit := store.AuditEntry{Action: action, Detail: "successful login", ActorUserID: user.ID, ActorUsername: user.Username, SourceIP: m.ClientIP(request)}
	// The session is created in one transaction with the one-time factor's
	// record and the upgraded password hash, so a sign-in that creates no
	// session spends no factor.
	createSession := func(candidate store.User, hash string, revision int64, totpEnabled bool, factor store.SignInFactor) error {
		return m.Store.CreateSignInSession(ctx, store.SignInSession{UserID: candidate.ID, PasswordHash: candidate.PasswordHash, UpgradedPasswordHash: hash, Revision: revision, TOTPEnabled: totpEnabled, Factor: factor, IDHash: digest(session), CSRF: csrf, Created: now, Expires: now.Add(SessionTTL), Audit: audit})
	}
	spent := func(err error) bool {
		return errors.Is(err, store.ErrTOTPReplay) || errors.Is(err, store.ErrRecoveryCodeUsed)
	}
	if err := createSession(user, upgradedHash, user.Revision, user.TOTPEnabled, factor); err != nil {
		if errors.Is(err, store.ErrTenantNotActive) {
			// A tenant that is disabled or being deleted stops sign-in. The
			// answer is the one a wrong password gets, so it does not tell
			// the caller that the password was right.
			m.failedScoped(source, account, loginClient)
			m.auditAccountFailure(ctx, "auth.login_failed", identity, user, request)
			return "", user, errors.New("invalid credentials")
		}
		if spent(err) {
			return factorSpent()
		}
		if !errors.Is(err, store.ErrSessionCredentialsChanged) {
			return "", user, err
		}
		// Credential state changed after the initial password/TOTP checks. Re-read
		// the authoritative row and repeat both checks before retrying; otherwise
		// a stale login could create a session after a password, TOTP, or disable
		// operation won the race.
		current, readErr := m.Store.GetAccount(ctx, user.ID)
		if readErr != nil || !current.Enabled {
			if readErr != nil {
				return "", user, readErr
			}
			return "", user, errors.New("credentials changed during login")
		}
		fallbackValid := false
		verifyErr := m.withArgon2(ctx, func() error {
			fallbackValid = VerifyPassword(current.PasswordHash, password)
			return nil
		})
		if errors.Is(verifyErr, ErrRateLimited) {
			m.auditLoginRateLimit(ctx, identity, request)
			return "", user, verifyErr
		}
		if verifyErr != nil || !fallbackValid {
			return "", user, errors.New("credentials changed during login")
		}
		retryFactor := store.NoSignInFactor
		if current.TOTPEnabled {
			// A password change or display-name edit may legitimately race the
			// session insert, but a TOTP re-enrolment must invalidate the factor
			// that was verified before the retry. Only reuse the accepted step
			// when the authoritative encrypted secret is unchanged; otherwise
			// validate the code against the new secret. A recovery code is
			// reused only while it is still one of the account's unused codes,
			// which the session transaction checks.
			otpValid := false
			switch {
			case factor.TOTPStep >= 0 && current.TOTPSecret == acceptedTOTPSecret:
				retryFactor.TOTPStep, otpValid = factor.TOTPStep, true
			case factor.RecoveryCodeHash != "":
				retryFactor.RecoveryCodeHash, otpValid = factor.RecoveryCodeHash, true
			case current.TOTPSecretError == nil:
				if step, stepValid := VerifyTOTPAtStep(current.TOTPSecret, otp, m.now()); stepValid {
					available, availableErr := m.Store.TOTPStepAvailable(ctx, current.ID, step)
					if availableErr != nil {
						return "", user, availableErr
					}
					if available {
						retryFactor.TOTPStep, otpValid = step, true
					}
				}
			}
			if !otpValid {
				return "", user, errors.New("credentials changed during login")
			}
		}
		if retryErr := createSession(current, "", current.Revision, current.TOTPEnabled, retryFactor); retryErr != nil {
			if spent(retryErr) {
				return factorSpent()
			}
			return "", user, retryErr
		}
		user, factor = current, retryFactor
	} else if upgradedHash != "" {
		user.PasswordHash = upgradedHash
		user.Revision++
	}
	if upgradedHash == "" {
		_ = m.Store.SetUserLastLogin(ctx, user.ID, now)
	}
	if factor.RecoveryCodeHash != "" {
		// The recovery code was marked used with the session.
		m.auditAccountFailure(ctx, "auth.recovery_code_used", identity, user, request)
	}
	// A successful sign-in clears the client's bucket for the account it
	// signed in to. It leaves the client's sign-in budget as it is, and a
	// shared loopback peer's failures and cooldown, which every client of
	// the peer shares as its budget: the failures, the account's own
	// included, stay counted until they leave the window or the block ends.
	// The success proves only this account's credentials. Clearing or
	// reducing the budget would let a client that holds one valid account
	// sign in between failed attempts on other names and never be
	// throttled.
	m.clearScoped(source, account)
	return session, user, nil
}

// ConfirmPassword applies the same per-client failure budget as login to
// sensitive, already-authenticated operations such as managing notification
// credentials. It intentionally returns only generic errors so callers cannot
// distinguish a missing administrator from a wrong password.
func (m *Manager) ConfirmPassword(ctx context.Context, request *http.Request, password string) error {
	return m.ConfirmPasswordForUser(ctx, request, store.LegacyAdminUserID, password)
}

// ConfirmPasswordForUser applies the password confirmation budget to the
// authenticated account that is about to perform a sensitive operation. The
// legacy ConfirmPassword wrapper remains for callers that predate RBAC, but
// web-managed administrators must be able to confirm with their own password
// rather than the original admin account's credential.
func (m *Manager) ConfirmPasswordForUser(ctx context.Context, request *http.Request, userID, password string) error {
	source := m.sourceScopeFor(request, "confirmation")
	account := "confirm:" + strings.TrimSpace(userID)
	if !m.allowScoped(source, account) {
		m.auditAccountRateLimit(ctx, "password-confirmation", userID, request)
		return ErrRateLimited
	}
	defer m.releaseScoped(source, account)
	user, err := m.Store.GetAccount(ctx, userID)
	var passwordValid bool
	if err == nil && user.Enabled {
		if verifyErr := m.withArgon2(ctx, func() error {
			passwordValid = VerifyPassword(user.PasswordHash, password)
			return nil
		}); verifyErr != nil {
			if errors.Is(verifyErr, ErrRateLimited) {
				m.auditAccountRateLimit(ctx, "password-confirmation", userID, request)
				return verifyErr
			}
			err = verifyErr
		}
	}
	if err != nil || !user.Enabled || !passwordValid {
		m.failedScoped(source, account, "")
		m.auditConfirmationFailure(ctx, "auth.password_confirmation_failed", "password confirmation", userID, user, request)
		return errors.New("password confirmation failed")
	}
	m.clearScoped(source, account)
	return nil
}

// ConfirmTOTPForUser proves the currently configured second factor for a
// sensitive security mutation. Unlike VerifyTOTPAt it consumes the accepted
// time step (or a one-use recovery code), so a captured factor cannot be
// replayed to disable or replace TOTP.
func (m *Manager) ConfirmTOTPForUser(ctx context.Context, request *http.Request, userID, otp, recovery string) error {
	source := m.sourceScopeFor(request, "totp-confirmation")
	account := "totp-confirm:" + strings.TrimSpace(userID)
	if !m.allowScoped(source, account) {
		m.auditAccountRateLimit(ctx, "totp-confirmation", userID, request)
		return ErrRateLimited
	}
	defer m.releaseScoped(source, account)
	user, err := m.Store.GetAccount(ctx, userID)
	// The account's budget of wrong codes is the one its sign-ins use; see
	// admitSecondFactor. A confirmation that the budget refuses checks no
	// code, so it spends no time step or recovery code, and gets the answer
	// of a wrong code.
	admitted := false
	if err == nil {
		admitted = m.admitSecondFactor(user.ID, m.now())
		if admitted {
			defer m.releaseSecondFactor(user.ID)
		}
	}
	valid := false
	if admitted && user.Enabled && user.TOTPEnabled && user.TOTPSecretError == nil {
		if step, stepValid := VerifyTOTPAtStep(user.TOTPSecret, otp, m.now()); stepValid {
			valid, err = m.Store.ConsumeTOTPStep(ctx, user.ID, step, m.now())
		}
	}
	if admitted && !valid && err == nil && recovery != "" {
		valid, err = m.Store.ConsumeRecoveryCodeTextForUser(ctx, user.ID, recovery, m.now())
	}
	if err != nil {
		if errors.Is(err, ErrRateLimited) {
			m.auditAccountRateLimit(ctx, "totp-confirmation", userID, request)
			return err
		}
		valid = false
	}
	if !valid {
		m.failedScoped(source, account, "")
		m.auditConfirmationFailure(ctx, "auth.totp_confirmation_failed", "TOTP confirmation", userID, user, request)
		if admitted {
			m.secondFactorFailed(ctx, user, request)
		}
		return errors.New("current one-time code is required")
	}
	m.clearScoped(source, account)
	return nil
}

// auditAuthFailure records an authentication security event without allowing
// an unavailable audit table to alter the response to the original request.
// Values are bounded and never contain passwords, OTPs, or recovery codes.
// The event names no account, so it belongs to the default tenant, whose
// console serves the first-run setup.
func (m *Manager) auditAuthFailure(ctx context.Context, action, subject string, request *http.Request) {
	m.recordAuthEvent(ctx, action, subject, "", false, request)
}

// auditActivationFailure records a failed redemption of the activation or
// password-reset link in the link's scope; see activationScope.
func (m *Manager) auditActivationFailure(ctx context.Context, link store.ActivationLink, request *http.Request) {
	tenantID, platform := activationScope(link)
	m.recordAuthEvent(ctx, "auth.activation_failed", "activation", tenantID, platform, request)
}

// auditActivationRateLimit is auditRateLimit for a redemption of the
// activation or password-reset link: the transition is recorded, and
// coalesced, in the link's scope; see activationScope.
func (m *Manager) auditActivationRateLimit(ctx context.Context, link store.ActivationLink, request *http.Request) {
	tenantID, platform := activationScope(link)
	if m.claimRateAudit("activation", tenantID, platform, request) {
		m.recordAuthEvent(ctx, "auth.rate_limited", "activation", tenantID, platform, request)
	}
}

// activationScope returns the scope of the records of a redemption of the
// link, which the successful redemption's record has too: the tenant of the
// link's account, or platform scope for an account without a tenant, a
// platform administrator's invitation. A token that no link has, or a link
// that could not be read, names no account, so its records belong to the
// default tenant, whose console serves activation.
func activationScope(link store.ActivationLink) (string, bool) {
	if !link.Found {
		return "", false
	}
	return link.TenantID, link.TenantID == ""
}

// auditUnknownAccountFailure is auditAuthFailure for a sign-in with a
// username that no account has. No tenant owns the name, so the record
// belongs to the platform, not to the default tenant.
func (m *Manager) auditUnknownAccountFailure(ctx context.Context, action, subject string, request *http.Request) {
	m.recordAuthEvent(ctx, action, subject, "", true, request)
}

// auditAccountFailure is auditAuthFailure for an event about a known
// account: the record belongs to the account's tenant, so that tenant's
// administrators see the attempts on its accounts. A platform
// administrator has no tenant, so the attempts on its account belong to the
// platform. An account that could not be read names no tenant, and its
// record belongs to the default tenant.
func (m *Manager) auditAccountFailure(ctx context.Context, action, subject string, account store.User, request *http.Request) {
	m.recordAuthEvent(ctx, action, subject, account.TenantID, account.Role == store.RolePlatformAdmin, request)
}

// auditConfirmationFailure records a failed password or TOTP confirmation
// by the signed-in account with the ID. The confirmation is the account's
// own action, so, as in the other account records, the account is the
// record's actor, by ID and username, with the actor kind of its role, and
// the detail names it. The record belongs to the account's tenant, or to
// platform scope for a platform administrator. An account that could not
// be read is named by its ID. The record never holds the submitted
// password, code, or recovery code.
func (m *Manager) auditConfirmationFailure(ctx context.Context, action, operation, userID string, account store.User, request *http.Request) {
	userID = strings.TrimSpace(userID)
	name := userID
	if account.ID != "" && account.Username != "" {
		name = account.Username
	}
	write := m.Store.AuditEntry
	if account.Role == store.RolePlatformAdmin {
		write = m.Store.Platform().AuditEntry
	}
	if err := write(ctx, store.AuditEntry{
		Action:        action,
		Detail:        operation + " failed for " + name,
		ActorUserID:   userID,
		ActorUsername: name,
		SourceIP:      m.ClientIP(request),
		TenantID:      account.TenantID,
	}); err != nil {
		slog.Default().Warn("security audit write failed", "action", action, "error", err)
	}
}

// recordAuthEvent writes the record of an authentication event in the
// tenant, or in platform scope. The request comes from a console without a
// session, so the actor is a unit actor, the kind of an anonymous console
// request.
func (m *Manager) recordAuthEvent(ctx context.Context, action, subject, tenantID string, platform bool, request *http.Request) {
	entry, write := m.authEvent(action, subject, tenantID, platform, request)
	if err := write(ctx, entry); err != nil {
		// Authentication failure records are deliberately best-effort so they do
		// not change the generic response contract, but a storage failure must
		// remain observable for operators. Store.AuditEntry persists through a
		// bounded context detached from request cancellation.
		slog.Default().Warn("security audit write failed", "action", action, "error", err)
	}
}

// authEvent returns the record of an authentication event, as
// recordAuthEvent writes it, and the write of its scope.
func (m *Manager) authEvent(action, subject, tenantID string, platform bool, request *http.Request) (store.AuditEntry, func(context.Context, store.AuditEntry) error) {
	subject = strings.TrimSpace(subject)
	if len(subject) > 80 {
		subject = subject[:80]
	}
	write := m.Store.AuditEntry
	if platform {
		write = m.Store.Platform().AuditEntry
	}
	return store.AuditEntry{
		Action:        action,
		Detail:        "authentication event for " + subject,
		ActorUsername: subject,
		SourceIP:      m.ClientIP(request),
		TenantID:      tenantID,
		ActorKind:     store.AuditActorUnit,
	}, write
}

// recordRateLimitInBackground writes the rate-limit record of a refused
// sign-in, which claimRateAudit has claimed, without holding up the refusal.
// Whether a refusal is the first of its scope in the window, and so has a
// record to write, depends on the account with the username; answering
// before the record is written keeps the refusal as fast for every username.
// The record is built from the request now and written by a background
// write, of which at most rateLimitRecordsPending wait for the writer at
// once. When none is free, the record is not written and the claim is
// dropped, so a later refusal in the scope writes it.
func (m *Manager) recordRateLimitInBackground(ctx context.Context, subject, tenantID string, platform bool, request *http.Request) {
	entry, write := m.authEvent("auth.rate_limited", subject, tenantID, platform, request)
	m.recordAuditInBackground(ctx, entry, write, func(err error, submitted bool) {
		if !submitted || err != nil {
			m.unclaimRateAudit(subject, tenantID, platform, request)
		}
	})
}

// accountSignInFailureState tracks a known account's wrong-password attempts
// across client addresses. The successful audit claim is kept for one
// detection window so a temporary dip below the threshold cannot cause a
// second alert when attempts cross it again.
type accountSignInFailureState struct {
	failures     []time.Time
	lastAlertAt  time.Time
	lastTouched  time.Time
	claim        uint64
	pendingAudit bool
}

// recordAccountPasswordFailure aggregates only wrong passwords for an
// enabled account already found by the login path. It does no database work
// on the request goroutine; a bounded background queue writes one audit
// record when the account reaches the threshold.
func (m *Manager) recordAccountPasswordFailure(ctx context.Context, account store.User) {
	if !account.Enabled || account.ID == "" || account.Username == "" {
		return
	}

	platform := account.Role == store.RolePlatformAdmin
	if !platform && account.TenantID == "" {
		return
	}
	key := accountSignInFailureKey(account, platform)
	now := m.now()

	m.mu.Lock()
	m.ensureScopedLimiterMapsLocked()
	state := m.accountSignInFailures[key]
	if state == nil {
		if len(m.accountSignInFailures) >= authLimiterMaxEntries && !m.evictAccountSignInFailureLocked(now) {
			m.mu.Unlock()
			return
		}
		state = &accountSignInFailureState{}
		m.accountSignInFailures[key] = state
	}
	state.recentFailures(now)
	state.failures = append(state.failures, now)
	if len(state.failures) > model.SecurityAlertAccountSignInFailureCount {
		state.failures = state.failures[len(state.failures)-model.SecurityAlertAccountSignInFailureCount:]
	}
	state.lastTouched = now
	if len(state.failures) < model.SecurityAlertAccountSignInFailureCount || state.pendingAudit ||
		(!state.lastAlertAt.IsZero() && now.Sub(state.lastAlertAt) < authFailureWindow) {
		m.mu.Unlock()
		return
	}
	state.lastAlertAt = now
	state.pendingAudit = true
	m.accountFailureClaim++
	if m.accountFailureClaim == 0 {
		m.accountFailureClaim++
	}
	state.claim = m.accountFailureClaim
	claim := state.claim
	m.mu.Unlock()

	entry := store.AuditEntry{
		Action:        "auth.sign_in_failures",
		Detail:        fmt.Sprintf("at least %d incorrect passwords for a known account within five minutes", model.SecurityAlertAccountSignInFailureCount),
		ActorUserID:   account.ID,
		ActorUsername: account.Username,
		TenantID:      account.TenantID,
		ActorKind:     store.AuditActorUnit,
	}
	write := m.Store.AuditEntry
	if platform {
		entry.TenantID = ""
		entry.ActorKind = store.AuditActorPlatform
		write = m.Store.Platform().AuditEntry
	}
	// The aggregate is keyed by account, not source. Suppress request
	// attribution too, so neither the stored record nor its alert receives the
	// address of whichever client happened to cross the threshold.
	ctx = store.WithAuditContext(ctx, "", "")
	m.recordAuditInBackground(ctx, entry, write, func(err error, submitted bool) {
		m.finishAccountSignInFailureAudit(key, claim, err, submitted)
	})
}

// finishAccountSignInFailureAudit releases the bounded pending claim once its
// writer finishes. A failed or unsubmitted write clears the cooldown so a
// later threshold crossing can retry; the claim token keeps a late result
// from an older attempt from changing a newer state.
func (m *Manager) finishAccountSignInFailureAudit(key string, claim uint64, err error, submitted bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.accountSignInFailures[key]
	if current == nil || current.claim != claim {
		return
	}
	current.pendingAudit = false
	if !submitted || err != nil {
		current.lastAlertAt = time.Time{}
	}
}

func accountSignInFailureKey(account store.User, platform bool) string {
	if platform {
		return "platform\x00" + account.ID
	}
	return "tenant\x00" + account.TenantID + "\x00" + account.ID
}

func (state *accountSignInFailureState) recentFailures(now time.Time) int {
	cut := now.Add(-authFailureWindow)
	kept := state.failures[:0]
	for _, failure := range state.failures {
		if failure.After(cut) {
			kept = append(kept, failure)
		}
	}
	state.failures = kept
	return len(kept)
}

// evictAccountSignInFailureLocked frees only a state that cannot suppress an
// alert in its current cooldown window. If all bounded slots are active, a
// new account is left untracked until an existing slot expires.
func (m *Manager) evictAccountSignInFailureLocked(now time.Time) bool {
	oldestKey := ""
	var oldest time.Time
	for key, state := range m.accountSignInFailures {
		if state.recentFailures(now) > 0 || state.pendingAudit ||
			(!state.lastAlertAt.IsZero() && now.Sub(state.lastAlertAt) < authFailureWindow) {
			continue
		}
		if oldestKey == "" || state.lastTouched.Before(oldest) {
			oldestKey, oldest = key, state.lastTouched
		}
	}
	if oldestKey == "" {
		return false
	}
	delete(m.accountSignInFailures, oldestKey)
	return true
}

// recordAuditInBackground writes an authentication audit entry without
// extending the sign-in response with storage latency. The shared channel
// bounds waiting writes, and completion is reported after the writer returns.
// submitted is false only when the queue had no slot.
func (m *Manager) recordAuditInBackground(ctx context.Context, entry store.AuditEntry, write func(context.Context, store.AuditEntry) error, finish func(error, bool)) {
	m.mu.Lock()
	if m.authAuditQueueClosed {
		m.mu.Unlock()
		if finish != nil {
			finish(errors.New("authentication audit writer is shutting down"), false)
		}
		slog.Default().Warn("security audit write skipped", "action", entry.Action, "reason", "authentication audit writer is shutting down")
		return
	}
	if m.rateRecordSlots == nil {
		m.rateRecordSlots = make(chan struct{}, rateLimitRecordsPending)
	}
	slots := m.rateRecordSlots
	select {
	case slots <- struct{}{}:
		if m.rateRecordsPending == 0 {
			m.rateRecordsIdle = make(chan struct{})
		}
		m.rateRecordsPending++
		m.mu.Unlock()
	default:
		m.mu.Unlock()
		if finish != nil {
			finish(errors.New("authentication audit queue is full"), false)
		}
		slog.Default().Warn("security audit write skipped", "action", entry.Action, "reason", "too many authentication audit records are waiting for the audit writer")
		return
	}
	detached := context.WithoutCancel(ctx)
	go func() {
		defer func() {
			<-slots
			m.mu.Lock()
			m.rateRecordsPending--
			if m.rateRecordsPending == 0 {
				close(m.rateRecordsIdle)
			}
			m.mu.Unlock()
		}()
		err := write(detached, entry)
		if err != nil {
			slog.Default().Warn("security audit write failed", "action", entry.Action, "error", err)
		}
		if finish != nil {
			finish(err, true)
		}
	}()
}

// WaitForRateLimitRecords waits until the authentication audit records being
// written in the background are complete, or ctx ends. It does not stop new
// audit records from being enqueued.
func (m *Manager) WaitForRateLimitRecords(ctx context.Context) error {
	m.mu.Lock()
	if m.rateRecordsPending == 0 {
		m.mu.Unlock()
		return nil
	}
	idle := m.rateRecordsIdle
	m.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// CloseAndWaitForAuthAuditWrites prevents new background audit writes and
// waits for records already accepted by the bounded queue. Call it after
// request handlers have drained and before closing the database.
func (m *Manager) CloseAndWaitForAuthAuditWrites(ctx context.Context) error {
	m.mu.Lock()
	m.authAuditQueueClosed = true
	if m.rateRecordsPending == 0 {
		m.mu.Unlock()
		return nil
	}
	idle := m.rateRecordsIdle
	m.mu.Unlock()
	select {
	case <-idle:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// auditRateLimit records only the transition into a rate-limited episode. A
// blocked client can send an unbounded number of rejected requests; writing an
// audit row for each one would turn the protection itself into a storage DoS.
// It is for an operation that names no account, setup, so the record
// belongs to the default tenant, as auditAuthFailure's does. Sign-in, the
// confirmations and activation name an account and use
// auditLoginRateLimit, auditAccountRateLimit and auditActivationRateLimit.
func (m *Manager) auditRateLimit(ctx context.Context, subject string, request *http.Request) {
	m.auditRateLimitIn(ctx, subject, request, false)
}

// auditRateLimitIn is auditRateLimit that records the transition in
// platform scope when platform is true, for an operation that belongs to no
// tenant, such as the platform setup, or a sign-in with a username that no
// account has.
func (m *Manager) auditRateLimitIn(ctx context.Context, subject string, request *http.Request, platform bool) {
	if m.claimRateAudit(subject, "", platform, request) {
		m.recordAuthEvent(ctx, "auth.rate_limited", subject, "", platform, request)
	}
}

// auditLoginRateLimit is auditRateLimit for a sign-in with the identity.
// The record belongs where the sign-in's failures do: the tenant of the
// account with the username, or platform scope for a platform
// administrator or a username that no account has. The account is looked
// up for every name alike, and the record is written in the background, so
// the refusal takes as long whatever the name.
func (m *Manager) auditLoginRateLimit(ctx context.Context, identity string, request *http.Request) {
	subject := "login:" + identity
	tenantID, platform := rateLimitScope(func() (store.User, error) {
		return m.Store.GetUserByUsername(ctx, identity)
	})
	if m.claimRateAudit(subject, tenantID, platform, request) {
		m.recordRateLimitInBackground(ctx, subject, tenantID, platform, request)
	}
}

// auditAccountRateLimit is auditRateLimit for the confirmation of a
// sensitive operation by the signed-in account with the ID. The record
// belongs to the account's tenant, or to platform scope for a platform
// administrator.
func (m *Manager) auditAccountRateLimit(ctx context.Context, subject, userID string, request *http.Request) {
	m.auditAccountRateLimitWith(ctx, subject, request, func() (store.User, error) {
		return m.Store.GetAccount(ctx, userID)
	})
}

// auditAccountRateLimitWith records the transition in the tenant of the
// account that lookup returns. An account without a tenant, a platform
// administrator's, and an account that lookup cannot find name no tenant,
// so their record belongs to platform scope and no tenant's audit shows
// it. Each scope has its own suppression window, so the account is looked
// up before the transition is claimed: one indexed read for each refused
// request, cheap next to the password hashing that the limiter protects.
func (m *Manager) auditAccountRateLimitWith(ctx context.Context, subject string, request *http.Request, lookup func() (store.User, error)) {
	tenantID, platform := rateLimitScope(lookup)
	if m.claimRateAudit(subject, tenantID, platform, request) {
		m.recordAuthEvent(ctx, "auth.rate_limited", subject, tenantID, platform, request)
	}
}

// rateLimitScope returns the scope of a rate-limit record about the account
// that lookup returns: the account's tenant, or platform scope for an
// account without one or an account that lookup cannot find.
func rateLimitScope(lookup func() (store.User, error)) (string, bool) {
	if account, err := lookup(); err == nil && account.TenantID != "" {
		return account.TenantID, false
	}
	return "", true
}

// claimRateAudit reports whether the rate-limit transition of the subject's
// endpoint from the request's source is to be recorded now in the scope of
// the record, the tenant, or platform scope when platform is true, and if
// so starts the suppression window of that scope. An empty tenant outside
// platform scope is the default tenant, where such a record belongs.
func (m *Manager) claimRateAudit(subject, tenantID string, platform bool, request *http.Request) bool {
	key := m.rateAuditKey(subject, tenantID, platform, request)
	now := m.now()
	m.mu.Lock()
	m.ensureScopedLimiterMapsLocked()
	last, exists := m.rateAudit[key]
	if exists && now.Sub(last) < authFailureWindow {
		m.mu.Unlock()
		return false
	}
	m.rateAudit[key] = now
	if len(m.rateAudit) > authLimiterMaxEntries {
		for candidate, timestamp := range m.rateAudit {
			if now.Sub(timestamp) >= authFailureWindow {
				delete(m.rateAudit, candidate)
			}
		}
		// Refusals from many sources can keep every window open. Drop the
		// oldest windows other than the one just started until the bound
		// holds, as the failure buckets do; a source whose window is dropped
		// gets its next record sooner, and nothing else changes.
		for len(m.rateAudit) > authLimiterMaxEntries {
			oldestKey, oldestAt := "", now
			for candidate, timestamp := range m.rateAudit {
				if candidate != key && (oldestKey == "" || timestamp.Before(oldestAt)) {
					oldestKey, oldestAt = candidate, timestamp
				}
			}
			if oldestKey == "" {
				break
			}
			delete(m.rateAudit, oldestKey)
		}
	}
	m.mu.Unlock()
	return true
}

// unclaimRateAudit ends the suppression window that claimRateAudit started
// for a record that could not be handed to the writer, so the next refusal
// in the scope claims it again.
func (m *Manager) unclaimRateAudit(subject, tenantID string, platform bool, request *http.Request) {
	key := m.rateAuditKey(subject, tenantID, platform, request)
	m.mu.Lock()
	delete(m.rateAudit, key)
	m.mu.Unlock()
}

// rateAuditKey returns the key of the suppression window of the subject's
// endpoint from the request's source in the scope of the record.
func (m *Manager) rateAuditKey(subject, tenantID string, platform bool, request *http.Request) string {
	// A blocked episode belongs to the resolved source, endpoint, and the
	// scope that the record is written in, not to attacker-controlled account
	// text. In particular, unknown-login subjects include the supplied
	// username; using that value here would let a caller rotate usernames and
	// force one durable audit row per attempt. Keep the account/identity in the
	// audit detail for diagnostics, but coalesce the suppression key to the
	// endpoint bucket so one source produces at most one rate-limit transition
	// per window for that operation in each scope. The scope comes from the
	// stored account, and every unknown username has platform scope, so
	// rotating names still coalesce, while one scope's record does not
	// suppress another's.
	scope := "platform"
	if !platform {
		tenantID = strings.TrimSpace(tenantID)
		if tenantID == "" {
			tenantID = store.DefaultTenantID
		}
		scope = "tenant:" + tenantID
	}
	return rateAuditEndpoint(subject) + "\x00" + m.sourceScopeFor(request, "rate") + "\x00" + scope
}

func rateAuditEndpoint(subject string) string {
	subject = strings.TrimSpace(subject)
	switch {
	case subject == "setup":
		return "setup"
	case subject == "activation":
		return "activation"
	case subject == "password-confirmation":
		return "password-confirmation"
	case strings.HasPrefix(subject, "login:"), strings.HasPrefix(subject, "unknown-login:"):
		return "login"
	default:
		return subject
	}
}

func requestRemote(request *http.Request) string {
	if request == nil {
		return "unknown"
	}
	return request.RemoteAddr
}

func sourceScope(request *http.Request) string {
	return "source:" + limiterKey(requestRemote(request))
}

func (m *Manager) sourceScope(request *http.Request) string {
	return m.sourceScopeFor(request, "auth")
}

func (m *Manager) sourceScopeFor(request *http.Request, namespace string) string {
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		namespace = "auth"
	}
	return "source:" + namespace + ":" + m.RateLimitIdentity(request)
}

// loginAccount returns the limiter name of the sign-in account with the
// identity. An identity longer than any username, which names no account,
// is oversizedLoginIdentity, so the size of a limiter key does not depend
// on the submitted name. Such a sign-in still checks a password and counts
// against the client's budget, as every sign-in with an unknown name does.
func loginAccount(identity string) string {
	if len(identity) > store.MaxUsernameBytes {
		identity = oversizedLoginIdentity
	}
	return "login:" + identity
}

func normalizeLoginIdentity(username string) string {
	identity := strings.ToLower(strings.TrimSpace(username))
	if identity == "" {
		return "admin"
	}
	return identity
}

// allowScoped checks the source backstop for an authentication operation.
// Account and token failure state is scoped to the operation, account, and
// resolved source. A single client behind a trusted proxy can be throttled
// without blocking the same account from another client. Sign-ins from a
// trustworthy client identity also have one budget for the client, see
// LoginAs and allowLoginClient. Shared loopback login sources instead use the
// same brief source-wide cooldown for existing and unknown usernames to
// prevent account enumeration, and the setups and activation through a
// shared loopback peer use it too, so wrong tokens from one client cannot
// block every client of the peer for five minutes. Password and TOTP
// confirmations through a loopback peer keep each account's limit but have
// no source backstop, so the accounts of one unit cannot block every
// account's confirmations.
func (m *Manager) allowScoped(source, account string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.ensureScopedLimiterMapsLocked()
	m.sweepLimiterIfDueLocked(now)
	// A loopback peer is not a trustworthy client identity when EdgeWatch is
	// behind an unconfigured tunnel or reverse proxy: every remote client can
	// collapse to 127.0.0.1 or ::1. Do not turn that shared identity into a
	// long hard lockout. A short source-wide cooldown still bounds sequential
	// guesses and keeps rate-limit behavior the same for existing and unknown
	// usernames. The Argon2 admission semaphore and in-flight caps below also
	// bound concurrent work. Once a trusted proxy names the client, ClientIP
	// resolves the forwarded address and this exception no longer applies, so
	// normal hard source/account limits remain for trustworthy client identities.
	// A proxy that names no client is shared in the same way; see sharedProxy.
	sharedLoopback := m.sharedLoopbackSource(source, account)
	// A password or TOTP confirmation through a loopback peer counts its
	// failures against the confirming account only; see
	// loopbackConfirmation.
	sourceBackstop := !m.loopbackConfirmation(source, account)
	accountKey := scopedAccountKey(source, account)
	if !sharedLoopback {
		if legacy := legacySourceScope(source); sourceBackstop && legacy != "" {
			if until, ok := m.blocked[legacy]; ok && now.Before(until) {
				return false
			}
		}
		if until, ok := m.blocked[source]; sourceBackstop && ok && now.Before(until) {
			return false
		}
		if account != "" {
			if until, ok := m.accountBlocked[scopedAccountKey(source, account)]; ok && now.Before(until) {
				return false
			}
		}
	} else if until, ok := m.blocked[source]; ok && now.Before(until) {
		return false
	}
	// Reserve the bounded admission while the caller performs Argon2 or a
	// storage lookup. Without this compare-and-reserve step a burst of
	// concurrent requests could all pass the check before any failure was
	// recorded, defeating the account/source thresholds.
	if sharedLoopback {
		// Keep a small per-peer admission ceiling for an untrusted shared
		// identity. Sequential attempts remain subject to the Argon2 work factor,
		// while a burst cannot consume every authentication worker.
		if m.sourceInFlight[source] >= authArgon2MaxConcurrent {
			return false
		}
		if accountKey != "" && m.accountInFlight[accountKey] >= authArgon2MaxConcurrent {
			return false
		}
	} else {
		admitted := m.sourceInFlight[source]
		if sourceBackstop {
			admitted += len(m.fails[source])
		}
		if admitted >= authSourceFailureThreshold {
			return false
		}
		if accountKey != "" && len(m.accountFails[accountKey])+m.accountInFlight[accountKey] >= authFailureThreshold {
			return false
		}
	}
	m.sourceInFlight[source]++
	if accountKey != "" {
		m.accountInFlight[accountKey]++
	}
	return true
}

func (m *Manager) rateLimitError(source, account string) error {
	if !m.sharedLoopbackSource(source, account) {
		return ErrRateLimited
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.blocked[source]
	if !ok {
		return &retryAfterRateLimit{delay: authSharedLoopbackRetryDelay}
	}
	if remaining := until.Sub(m.now()); remaining > 0 {
		return &retryAfterRateLimit{delay: remaining}
	}
	return &retryAfterRateLimit{delay: authSharedLoopbackRetryDelay}
}

// allowLoginClient admits a sign-in to the client's sign-in budget and
// reserves its place until releaseLoginClient: the client's recent failed
// sign-ins and its sign-ins in flight together stay below the threshold.
// It refuses the sign-in while the client is blocked.
func (m *Manager) allowLoginClient(client string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.ensureScopedLimiterMapsLocked()
	m.sweepLimiterIfDueLocked(now)
	until, ok := m.loginClientBlocked[client]
	if ok && now.Before(until) {
		return false
	}
	if len(m.loginClientFails[client])+m.loginClientInFlight[client] >= authFailureThreshold {
		return false
	}
	m.loginClientInFlight[client]++
	return true
}

// releaseScoped drops an admission reservation made before the expensive or
// failure-prone portion of an authentication request. Failure recording is
// deliberately separate so successful requests do not consume the budget.
func (m *Manager) releaseScoped(source, account string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureScopedLimiterMapsLocked()
	if m.sourceInFlight[source] > 1 {
		m.sourceInFlight[source]--
	} else {
		delete(m.sourceInFlight, source)
	}
	key := scopedAccountKey(source, account)
	if key == "" {
		return
	}
	if m.accountInFlight[key] > 1 {
		m.accountInFlight[key]--
	} else {
		delete(m.accountInFlight, key)
	}
}

// releaseLoginClient drops the reservation of allowLoginClient. A failed
// sign-in is recorded by failedScoped before the release, so the
// reservation of a success costs the budget nothing.
func (m *Manager) releaseLoginClient(client string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureScopedLimiterMapsLocked()
	if m.loginClientInFlight[client] > 1 {
		m.loginClientInFlight[client]--
	} else {
		delete(m.loginClientInFlight, client)
	}
}

// secondFactorState is an account's record of wrong second factors: the
// times of its latest wrong codes within secondFactorFailureWindow, at most
// secondFactorFailureThreshold of them, the end of its lockout, the
// lockouts since the record started, and the checks of its codes in
// flight. The record ends, and with it the doubling of the lockouts, once
// the account has had no wrong code for secondFactorFailureWindow.
type secondFactorState struct {
	failures    []time.Time
	lockedUntil time.Time
	lockouts    int
	inFlight    int
}

// recentFailuresLocked drops the failures that left the window and returns
// how many remain.
func (state *secondFactorState) recentFailuresLocked(now time.Time) int {
	cut := now.Add(-secondFactorFailureWindow)
	kept := state.failures[:0]
	for _, failure := range state.failures {
		if failure.After(cut) {
			kept = append(kept, failure)
		}
	}
	state.failures = kept
	return len(kept)
}

// admitSecondFactor reserves the check of a one-time or recovery code of
// the account with the ID, whose password the caller verified, until
// releaseSecondFactor. The budget is the account's own, whichever clients
// send the codes and however many there are, so it bounds the guesses at
// the account's second factor after a password leak. It refuses the check
// while the account is locked out, and while as many checks are in flight
// as wrong codes would start a lockout: before the threshold, the wrong
// codes it has left; after it, one, because every wrong code then starts
// the next lockout. Concurrent requests therefore cannot check more codes
// than the budget allows. A refused check costs the budget nothing. now is
// the time of the check, which the caller reads.
func (m *Manager) admitSecondFactor(userID string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureScopedLimiterMapsLocked()
	state := m.secondFactor[userID]
	if state == nil {
		state = &secondFactorState{}
		m.secondFactor[userID] = state
	}
	if now.Before(state.lockedUntil) {
		return false
	}
	room := max(secondFactorFailureThreshold-state.recentFailuresLocked(now), 1)
	if state.inFlight >= room {
		return false
	}
	state.inFlight++
	return true
}

// releaseSecondFactor drops the reservation of admitSecondFactor. The
// account's record stays while it has a wrong code in the window, a
// lockout in effect, or another check in flight.
func (m *Manager) releaseSecondFactor(userID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	state := m.secondFactor[userID]
	if state == nil {
		return
	}
	if state.inFlight > 0 {
		state.inFlight--
	}
	if secondFactorStateIdle(now, state) {
		delete(m.secondFactor, userID)
	}
}

// failedSecondFactor records a wrong code of the account with the ID that
// admitSecondFactor admitted. A failure that brings the account's wrong
// codes within the window to the threshold starts a lockout, of
// secondFactorLockoutBase doubled for every earlier lockout of the record,
// up to secondFactorLockoutMax; failedSecondFactor returns its length, or
// zero when the failure starts none.
func (m *Manager) failedSecondFactor(userID string) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.ensureScopedLimiterMapsLocked()
	state := m.secondFactor[userID]
	if state == nil {
		state = &secondFactorState{}
		m.secondFactor[userID] = state
	}
	state.recentFailuresLocked(now)
	state.failures = append(state.failures, now)
	if excess := len(state.failures) - secondFactorFailureThreshold; excess > 0 {
		state.failures = state.failures[excess:]
	}
	if len(state.failures) < secondFactorFailureThreshold || now.Before(state.lockedUntil) {
		return 0
	}
	lockout := secondFactorLockoutBase
	for range state.lockouts {
		if lockout >= secondFactorLockoutMax {
			break
		}
		lockout *= 2
	}
	lockout = min(lockout, secondFactorLockoutMax)
	state.lockouts++
	state.lockedUntil = now.Add(lockout)
	return lockout
}

// secondFactorStateIdle reports whether the account's record holds nothing
// that the budget still needs: no wrong code in the window, no lockout in
// effect, and no check in flight.
func secondFactorStateIdle(now time.Time, state *secondFactorState) bool {
	return state.inFlight == 0 && !now.Before(state.lockedUntil) && state.recentFailuresLocked(now) == 0
}

// secondFactorFailed records a wrong code of the account, which
// admitSecondFactor admitted, and when the failure starts a lockout,
// records the lockout in the account's scope: one record for each
// lockout, however many codes it then refuses.
func (m *Manager) secondFactorFailed(ctx context.Context, account store.User, request *http.Request) {
	lockout := m.failedSecondFactor(account.ID)
	if lockout == 0 {
		return
	}
	entry, write := m.authEvent("auth.second_factor_locked", account.Username, account.TenantID, account.Role == store.RolePlatformAdmin, request)
	entry.Detail = fmt.Sprintf("one-time and recovery codes of %s are refused for %s after %d wrong codes", entry.ActorUsername, lockoutText(lockout), secondFactorFailureThreshold)
	if err := write(ctx, entry); err != nil {
		slog.Default().Warn("security audit write failed", "action", entry.Action, "error", err)
	}
}

// lockoutText describes the length of a second-factor lockout, a whole
// number of minutes or hours, for its audit record.
func lockoutText(lockout time.Duration) string {
	if lockout < time.Hour {
		return strconv.Itoa(int(lockout/time.Minute)) + " minutes"
	}
	if hours := int(lockout / time.Hour); hours != 1 {
		return strconv.Itoa(hours) + " hours"
	}
	return "1 hour"
}

// failedScoped records a failed authentication in the source backstop and in
// the source's bucket for the account. For a sign-in from a client with its
// own address, loginClient names the client's sign-in budget, and the
// failure is recorded there too; every other operation passes "". A
// confirmation through a loopback peer is recorded in the account's bucket
// only.
func (m *Manager) failedScoped(source, account, loginClient string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.ensureScopedLimiterMapsLocked()
	m.sweepLimiterIfDueLocked(now)
	if source != "" && !m.loopbackConfirmation(source, account) {
		recordFailureLocked(now, source, authSourceFailureThreshold, m.fails, m.blocked)
	}
	if account != "" && !m.sharedLoopbackSource(source, account) {
		// Keep normal failure buckets source-scoped. Shared loopback logins use
		// one short source-wide cooldown instead of account-specific blocks, so
		// rate-limit responses do not disclose whether the account exists.
		accountKey := scopedAccountKey(source, account)
		recordFailureLocked(now, accountKey, authFailureThreshold, m.accountFails, m.accountBlocked)
	}
	if loginClient != "" && !m.sharedLoopbackSource(source, account) {
		recordFailureLocked(now, loginClient, authFailureThreshold, m.loginClientFails, m.loginClientBlocked)
	}
	if m.sharedLoopbackSource(source, account) && len(m.fails[source]) >= authFailureThreshold {
		// The normal source backstop is five minutes at a much higher threshold.
		// Replace it for a shared loopback sign-in, setup, or activation with
		// the same brief cooldown for known-account and unknown-account
		// failures, and for every token.
		m.blocked[source] = now.Add(authSharedLoopbackRetryDelay)
	}
}

// clearScoped clears the source's bucket for the account and the source
// backstop after a successful operation. It never clears a client's sign-in
// budget, and it never clears a shared loopback peer's failures and
// cooldown, which are the sign-in budget of every client of the peer;
// LoginAs explains why. Those failures leave the window as a client's
// budget's do.
func (m *Manager) clearScoped(source, account string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureScopedLimiterMapsLocked()
	accountKey := scopedAccountKey(source, account)
	delete(m.accountFails, accountKey)
	delete(m.accountBlocked, accountKey)
	if m.sharedLoopbackSource(source, account) {
		return
	}
	delete(m.fails, source)
	delete(m.blocked, source)
	// Clear a legacy bucket as well when a compatibility caller and a normal
	// request share a source. This avoids a successful login being followed by
	// a stale test/old-client lockout.
	legacy := legacySourceScope(source)
	delete(m.fails, legacy)
	delete(m.blocked, legacy)
}

func scopedAccountKey(source, account string) string {
	if strings.TrimSpace(account) == "" {
		return ""
	}
	return strings.TrimSpace(source) + "\x00" + strings.TrimSpace(account)
}

// sharedLoopbackSource reports whether the operation comes from a shared
// address, as loopbackSource recognizes it, and is one of the anonymous
// operations that get the short source-wide cooldown there instead of the
// hard limits: sign-in, and the redemption of a setup, platform setup, or
// activation token.
func (m *Manager) sharedLoopbackSource(source, account string) bool {
	account = strings.TrimSpace(account)
	shared := false
	for _, prefix := range []string{"login:", "setup:", "platform-setup:", "activation:"} {
		shared = shared || strings.HasPrefix(account, prefix)
	}
	return shared && m.loopbackSource(source)
}

// loopbackConfirmation reports whether the operation is a password or TOTP
// confirmation from a shared address, as loopbackSource recognizes it. Every
// signed-in account of every unit, and every platform administrator, may
// confirm from that address, so a failed confirmation there counts only in
// the source's bucket for the confirming account, never in the source
// backstop: the failures of one unit's accounts cannot block the
// confirmations of another unit or of the platform. Each account keeps its
// own limit, and a confirmation needs a session of the account.
func (m *Manager) loopbackConfirmation(source, account string) bool {
	account = strings.TrimSpace(account)
	if !strings.HasPrefix(account, "confirm:") && !strings.HasPrefix(account, "totp-confirm:") {
		return false
	}
	return m.loopbackSource(source)
}

// loopbackSource reports whether many clients may share the source's client
// address: a loopback address, which every client of a tunnel or reverse proxy
// on the host has when the proxy is not trusted or names no client, or the
// address of a proxy as sharedProxy recognizes it.
func (m *Manager) loopbackSource(source string) bool {
	ip := net.ParseIP(legacySourceScope(source))
	return ip != nil && (ip.IsLoopback() || m.sharedProxy(ip))
}

func legacySourceScope(source string) string {
	if !strings.HasPrefix(source, "source:") {
		return ""
	}
	value := strings.TrimPrefix(source, "source:")
	// Scoped source keys are encoded as source:<namespace>:<client>. Split
	// only at the namespace delimiter so IPv6 literals keep all of their
	// colons. The legacy form source:<client> is returned unchanged.
	if index := strings.IndexByte(value, ':'); index >= 0 {
		if address := value[index+1:]; address != "" {
			return address
		}
		return ""
	}
	return value
}

func limiterKey(remote string) string {
	value := strings.TrimSpace(remote)
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	// RemoteAddr normally includes a port, but callers and tests may provide a
	// bare address. Parse it as a complete IP before attempting any permissive
	// fallback; splitting a bare IPv6 literal at its last colon would silently
	// turn one client into a different limiter bucket.
	if ip := net.ParseIP(strings.Trim(value, "[]")); ip != nil {
		return ip.String()
	}
	return value
}

func (m *Manager) ensureScopedLimiterMapsLocked() {
	if m.fails == nil {
		m.fails = map[string][]time.Time{}
	}
	if m.blocked == nil {
		m.blocked = map[string]time.Time{}
	}
	if m.accountFails == nil {
		m.accountFails = map[string][]time.Time{}
	}
	if m.accountBlocked == nil {
		m.accountBlocked = map[string]time.Time{}
	}
	if m.loginClientFails == nil {
		m.loginClientFails = map[string][]time.Time{}
	}
	if m.loginClientBlocked == nil {
		m.loginClientBlocked = map[string]time.Time{}
	}
	if m.sourceInFlight == nil {
		m.sourceInFlight = map[string]int{}
	}
	if m.accountInFlight == nil {
		m.accountInFlight = map[string]int{}
	}
	if m.loginClientInFlight == nil {
		m.loginClientInFlight = map[string]int{}
	}
	if m.rateAudit == nil {
		m.rateAudit = map[string]time.Time{}
	}
	if m.accountSignInFailures == nil {
		m.accountSignInFailures = map[string]*accountSignInFailureState{}
	}
	if m.secondFactor == nil {
		m.secondFactor = map[string]*secondFactorState{}
	}
}

func recordFailureLocked(now time.Time, key string, threshold int, fails map[string][]time.Time, blocked map[string]time.Time) {
	if _, exists := fails[key]; !exists {
		if _, exists := blocked[key]; !exists {
			evictFailureBucketLocked(now, fails, blocked)
		}
	}
	values := fails[key]
	cut := now.Add(-authFailureWindow)
	kept := values[:0]
	for _, value := range values {
		if value.After(cut) {
			kept = append(kept, value)
		}
	}
	kept = append(kept, now)
	if len(kept) > threshold {
		kept = kept[len(kept)-threshold:]
	}
	fails[key] = kept
	if len(kept) >= threshold {
		blocked[key] = now.Add(authBlockDuration)
	}
}

func evictFailureBucketLocked(now time.Time, fails map[string][]time.Time, blocked map[string]time.Time) {
	count := len(fails)
	for key := range blocked {
		if _, present := fails[key]; !present {
			count++
		}
	}
	if count < authLimiterMaxEntries {
		return
	}
	oldestKey := ""
	oldestAt := now
	visited := 0
	for key, values := range fails {
		if visited >= authLimiterEvictionSample {
			break
		}
		visited++
		if len(values) == 0 {
			continue
		}
		activity := values[len(values)-1]
		if oldestKey == "" || activity.Before(oldestAt) {
			oldestKey, oldestAt = key, activity
		}
	}
	visited = 0
	for key, until := range blocked {
		if visited >= authLimiterEvictionSample {
			break
		}
		visited++
		activity := until.Add(-authBlockDuration)
		if oldestKey == "" || activity.Before(oldestAt) {
			oldestKey, oldestAt = key, activity
		}
	}
	if oldestKey != "" {
		delete(fails, oldestKey)
		delete(blocked, oldestKey)
	}
}

func (m *Manager) sweepLimiterLocked(now time.Time) {
	sweepFailureBucketLocked(now, m.fails, m.blocked, authSourceFailureThreshold)
	if m.accountFails != nil {
		sweepFailureBucketLocked(now, m.accountFails, m.accountBlocked, authFailureThreshold)
	}
	if m.loginClientFails != nil {
		sweepFailureBucketLocked(now, m.loginClientFails, m.loginClientBlocked, authFailureThreshold)
	}
	for userID, state := range m.secondFactor {
		if secondFactorStateIdle(now, state) {
			delete(m.secondFactor, userID)
		}
	}
	for key, state := range m.accountSignInFailures {
		if state.recentFailures(now) == 0 && !state.pendingAudit &&
			(state.lastAlertAt.IsZero() || now.Sub(state.lastAlertAt) >= authFailureWindow) {
			delete(m.accountSignInFailures, key)
		}
	}
}

// sweepLimiterIfDueLocked amortizes full-map expiry work across requests.
// Callers hold m.mu, and their own keys still check timestamps on admission.
func (m *Manager) sweepLimiterIfDueLocked(now time.Time) {
	if !m.lastLimiterSweep.IsZero() && now.Sub(m.lastLimiterSweep) < authLimiterSweepInterval {
		return
	}
	m.sweepLimiterLocked(now)
	m.lastLimiterSweep = now
}

func sweepFailureBucketLocked(now time.Time, fails map[string][]time.Time, blocked map[string]time.Time, threshold int) {
	cut := now.Add(-authFailureWindow)
	for key, values := range fails {
		kept := values[:0]
		for _, value := range values {
			if value.After(cut) {
				kept = append(kept, value)
			}
		}
		if len(kept) == 0 {
			delete(fails, key)
			continue
		}
		if len(kept) > threshold {
			kept = kept[len(kept)-threshold:]
		}
		fails[key] = kept
	}
	for key, until := range blocked {
		if !now.Before(until) {
			delete(blocked, key)
		}
	}
}

// netSplitHostPort delegates to the standard parser so bracketed IPv6
// addresses are handled correctly. Callers that need to tolerate a bare
// address should use limiterKey's explicit IP fallback instead of guessing
// where an IPv6 host ends and a port begins.
func netSplitHostPort(v string) (string, string, error) {
	return net.SplitHostPort(strings.TrimSpace(v))
}

func (m *Manager) Authenticate(ctx context.Context, r *http.Request) (store.Session, bool) {
	return m.authenticate(ctx, r, true)
}

// AuthenticateReadOnly validates a session without refreshing its idle
// timestamp. It is used for API reads, including background polling, and for
// long-lived SSE connections so automated requests cannot keep an otherwise
// idle session alive or contend for SQLite's writer connection.
func (m *Manager) AuthenticateReadOnly(ctx context.Context, r *http.Request) (store.Session, bool) {
	return m.authenticate(ctx, r, false)
}

// RecordActivity advances the idle deadline after real user activity. It is
// intentionally separate from authentication so background GET polling stays
// read-only. The store performs a conditional update, which coalesces activity
// across concurrent browser tabs as well as within one tab.
func (m *Manager) RecordActivity(ctx context.Context, session store.Session) error {
	now := m.now()
	if now.Sub(session.LastSeenAt) < sessionActivityTouchInterval {
		return nil
	}
	timeout := m.activityWriteTimeout
	if timeout <= 0 {
		timeout = sessionActivityWriteTimeout
	}
	writeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := m.Store.TouchSessionIfStale(writeCtx, session.IDHash, now, session.ExpiresAt, now.Add(-sessionActivityTouchInterval))
	return err
}

func (m *Manager) authenticate(ctx context.Context, r *http.Request, touch bool) (store.Session, bool) {
	cookie, ok := SessionCookieFromRequest(r, m.SessionCookieSecure(r))
	if !ok {
		return store.Session{}, false
	}
	session, err := m.Store.GetSession(ctx, digest(cookie.Value))
	if err != nil {
		return store.Session{}, false
	}
	if session.UserID == "" {
		session.UserID = store.LegacyAdminUserID
	}
	// The account is read globally: authentication runs before any tenant
	// scope exists. Its tenant, read from users as GetSession and
	// TenantScopeForSession read it, must be the session's.
	user, err := m.Store.GetAccount(ctx, session.UserID)
	if err != nil || !user.Enabled || user.TenantID != session.TenantID {
		return store.Session{}, false
	}
	now := m.now()
	if !now.Before(session.ExpiresAt) || now.Sub(session.LastSeenAt) > IdleTTL {
		// Expired sessions are rejected immediately, but do not synchronously
		// delete them here: authentication is on the request path and SQLite may
		// be busy with a long-running writer. Absolute-expiry cleanup removes old
		// rows in the background.
		return store.Session{}, false
	}
	// Keep the trusted-browser lifetime absolute from the original login. The
	// idle timestamp is refreshed on activity, but an active browser cannot
	// extend a session beyond its 30-day expiry.
	if touch {
		_ = m.Store.TouchSession(ctx, session.IDHash, now, session.ExpiresAt)
	}
	session.Username, session.DisplayName, session.Role = user.Username, user.DisplayName, user.Role
	session.TOTPEnrollmentRequired = m.TOTPEnrollmentRequired(ctx, user)
	session.SourceIP = m.ClientIP(r)
	return session, true
}

func (m *Manager) Logout(ctx context.Context, r *http.Request) error {
	if cookie, ok := SessionCookieFromRequest(r, m.SessionCookieSecure(r)); ok {
		return m.Store.DeleteSessionWithAudit(ctx, digest(cookie.Value), "admin.logout", "session ended")
	}
	return nil
}

// LogoutSession is the role-aware variant used by the web API. It keeps the
// legacy Logout method above for CLI/tests while attributing new sign-outs to
// the actual account and avoiding a second session lookup.
func (m *Manager) LogoutSession(ctx context.Context, r *http.Request, session store.Session) error {
	cookie, ok := SessionCookieFromRequest(r, m.SessionCookieSecure(r))
	if !ok {
		return nil
	}
	action := "user.logout"
	if session.Role == store.RoleAdministrator {
		action = "admin.logout"
	}
	return m.Store.DeleteSessionWithAuditEntry(ctx, digest(cookie.Value), store.AuditEntry{Action: action, Detail: "session ended", ActorUserID: session.UserID, ActorUsername: session.Username})
}

func (m *Manager) CheckCSRF(r *http.Request, session store.Session) bool {
	if r == nil || session.CSRFToken == "" {
		return false
	}
	token := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if token == "" {
		return false
	}
	return hmac.Equal([]byte(session.CSRFToken), []byte(token))
}

func SetSessionCookie(w http.ResponseWriter, raw string, secure bool) {
	if secure {
		http.SetCookie(w, newSessionCookie(raw, int(SessionTTL/time.Second), true))
		return
	}
	setLoopbackSessionCookie(w, raw, int(SessionTTL/time.Second))
}

func ClearSessionCookie(w http.ResponseWriter, secure bool) {
	// Clear both the old cookie and the prefixed HTTPS cookie so an upgrade
	// signs the browser out even when the logout request comes through a
	// different supported transport.
	// The plain cookie has an empty value and expires immediately; it only removes
	// the loopback HTTP name and carries no session credential.
	// codeql[go/cookie-secure-not-set]

	http.SetCookie(w, newSessionCookieForName(SessionCookie, "", -1, secure))
	http.SetCookie(w, newSessionCookieForName(SecureSessionCookie, "", -1, true))
}

func newSessionCookie(raw string, maxAge int, secure bool) *http.Cookie {
	name := SessionCookie
	if secure {
		name = SecureSessionCookie
	}
	return newSessionCookieForName(name, raw, maxAge, secure)
}

func newSessionCookieForName(name, raw string, maxAge int, secure bool) *http.Cookie {
	return &http.Cookie{Name: name, Value: raw, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge}
}

func setLoopbackSessionCookie(w http.ResponseWriter, raw string, maxAge int) {
	// This is the only intentionally insecure-cookie branch: it is selected
	// exclusively for direct loopback HTTP access when no trusted proxy has
	// supplied HTTPS evidence. On a listener that is not loopback, every peer
	// that is not loopback gets the Secure cookie whatever Host it sends, and
	// all externally served requests use Secure.
	// codeql[go/cookie-secure-not-set]

	http.SetCookie(w, newSessionCookieForName(SessionCookie, raw, maxAge, false))
}

func NewTOTPSecret() (string, error) {
	raw, err := randomBytes(20)
	if err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

func VerifyTOTP(secret, code string) bool {
	return VerifyTOTPAt(secret, code, time.Now())
}

// VerifyTOTPAt validates a six-digit RFC 6238 code around the supplied time.
// Keeping the clock injectable makes authentication tests deterministic while
// the public VerifyTOTP helper remains convenient for callers.
func VerifyTOTPAt(secret, code string, at time.Time) bool {
	_, ok := VerifyTOTPAtStep(secret, code, at)
	return ok
}

// VerifyTOTPAtStep validates a code and returns the exact accepted time step.
// Every caller that accepts a code must record that step with the store's
// replay guard, so the code is accepted once: sign-in and TOTP confirmations
// consume it with ConsumeTOTPStep, and a TOTP enrolment records the step of
// the code that confirmed the pending secret when it saves the secret. The
// pure VerifyTOTP and VerifyTOTPAt helpers record nothing.
func VerifyTOTPAtStep(secret, code string, at time.Time) (int64, bool) {
	code = strings.Join(strings.Fields(code), "")
	if len(code) != 6 {
		return 0, false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	raw, err := decodeTOTPSecret(secret)
	if err != nil || len(raw) < 10 {
		return 0, false
	}
	now := at.Unix() / 30
	for offset := int64(-1); offset <= 1; offset++ {
		step := now + offset
		if step >= 0 && totpCodeRaw(raw, step) == code {
			return step, true
		}
	}
	return 0, false
}

func totpCode(secret string, counter int64) string {
	raw, err := decodeTOTPSecret(secret)
	if err != nil {
		return ""
	}
	return totpCodeRaw(raw, counter)
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errors.New("TOTP secret is empty")
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
}

func totpCodeRaw(raw []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	h := hmac.New(sha1.New, raw)
	_, _ = h.Write(msg[:])
	sum := h.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	n := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 | uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	return fmt.Sprintf("%06d", n%1000000)
}

func RecoveryCodes() ([]string, []string, error) {
	plain := make([]string, 10)
	hashes := make([]string, 10)
	for i := range plain {
		raw, err := randomBytes(16)
		if err != nil {
			return nil, nil, err
		}
		plain[i] = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		salt, err := randomBytes(16)
		if err != nil {
			return nil, nil, err
		}
		h := sha256.New()
		_, _ = h.Write(salt)
		_, _ = h.Write([]byte(plain[i]))
		hashes[i] = "v2$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + hex.EncodeToString(h.Sum(nil))
	}
	return plain, hashes, nil
}

func PasswordRequirements() map[string]any {
	return map[string]any{"minimum_length": PasswordMin, "algorithm": "argon2id"}
}
