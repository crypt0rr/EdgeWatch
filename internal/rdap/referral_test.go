package rdap

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	referralIANA     = "data.iana.org"
	referralRegional = "rdap.lacnic.net"
	referralNational = "rdap.registro.br"
	referralUnlisted = "rdap.registry.example"
)

// referralRegistries serves IANA's bootstrap, a regional registry, a national
// registry, and an unlisted server from one local TLS server. The client
// resolves their real names to the addresses in resolver, and every dial goes to
// the local server, so no request leaves the host.
type referralRegistries struct {
	server *httptest.Server
	client *Client
	// resolver holds the addresses of each name.
	resolver nameResolver
	// redirect is the target of the regional registry, and nationalRedirect,
	// when set, that of the national registry.
	redirect, nationalRedirect string

	mu       sync.Mutex
	requests []string
}

type nameResolver map[string]string

func (r nameResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	address := net.ParseIP(r[host])
	if address == nil {
		return nil, fmt.Errorf("no test address for %s", host)
	}
	return []net.IPAddr{{IP: address}}, nil
}

func newReferralRegistries(t *testing.T) *referralRegistries {
	t.Helper()
	f := &referralRegistries{resolver: nameResolver{referralIANA: "8.8.8.1", referralRegional: "8.8.8.2", referralNational: "8.8.8.3", referralUnlisted: "8.8.8.4"}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimSuffix(r.Host, ":443")
		f.mu.Lock()
		f.requests = append(f.requests, host)
		f.mu.Unlock()
		switch host {
		case referralIANA:
			// One document for both address families; a lookup uses the prefixes
			// of its own.
			fmt.Fprintf(w, `{"services":[[["200.0.0.0/7","2800::/12"],["https://%s/rdap/"]]]}`, referralRegional)
		case referralRegional:
			http.Redirect(w, r, f.redirect, http.StatusMovedPermanently)
		case referralNational:
			if f.nationalRedirect != "" {
				http.Redirect(w, r, f.nationalRedirect, http.StatusFound)
				return
			}
			fmt.Fprintf(w, `{"handle":"%[1]s","name":"National Net","country":"BR","links":[{"rel":"self","href":"https://%[2]s%[1]s"}]}`, r.URL.Path, referralNational)
		default:
			fmt.Fprint(w, `{"name":"Unexpected Net"}`)
		}
	}))
	t.Cleanup(f.server.Close)
	f.client = New(nil, true)
	f.client.Resolver = f.resolver
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- the local test server uses a self-signed certificate.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, f.server.Listener.Addr().String())
		},
	}
	f.client.HTTPClient = &http.Client{Transport: transport, Timeout: lookupTimeout}
	t.Cleanup(transport.CloseIdleConnections)
	return f
}

// contacted returns the hosts that got a request since the last call.
func (f *referralRegistries) contacted() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	requests := f.requests
	f.requests = nil
	return requests
}

// A regional registry refers a lookup to a national registry on the fixed list,
// which IANA's bootstrap does not name. Its record is the result, for both
// address families, and its own link is the source.
func TestLookupFollowsReferralToNationalRegistry(t *testing.T) {
	for _, address := range []string{"200.160.0.1", "2801:80::1"} {
		t.Run(address, func(t *testing.T) {
			f := newReferralRegistries(t)
			f.redirect = "https://" + referralNational + "/ip/" + address
			result, err := f.client.Lookup(context.Background(), address)
			if err != nil || result.Status != "success" || result.NetworkName != "National Net" || result.Country != "BR" || result.SourceURL != f.redirect {
				t.Fatalf("referred lookup = %+v, %v", result, err)
			}
			if got, want := f.contacted(), []string{referralIANA, referralRegional, referralNational}; !slices.Equal(got, want) {
				t.Fatalf("contacted %v, want %v", got, want)
			}
		})
	}
}

// The list allows exactly the authority of a national registry, over HTTPS and
// at a public address. Any other redirect is refused before a connection.
func TestLookupRefusesOtherReferrals(t *testing.T) {
	const address = "200.160.0.1"
	for _, check := range []struct {
		name, redirect, nationalRedirect, nationalAddress, reason string
	}{
		{name: "an unlisted server", redirect: "https://" + referralUnlisted + "/ip/" + address, reason: "not selected by the registry"},
		{name: "a name below a national registry", redirect: "https://sub." + referralNational + "/ip/" + address, reason: "not selected by the registry"},
		{name: "the domain of a national registry", redirect: "https://registro.br/ip/" + address, reason: "not selected by the registry"},
		{name: "another port of a national registry", redirect: "https://" + referralNational + ":8443/ip/" + address, reason: "not selected by the registry"},
		{name: "a national registry over plain HTTP", redirect: "http://" + referralNational + "/ip/" + address, reason: "HTTPS endpoint"},
		{name: "a national registry with credentials", redirect: "https://user@" + referralNational + "/ip/" + address, reason: "HTTPS endpoint"},
		{name: "a private address", redirect: "https://10.0.0.8/ip/" + address, reason: "not selected by the registry"},
		{name: "a national registry at a loopback address", redirect: "https://" + referralNational + "/ip/" + address, nationalAddress: "127.0.0.1", reason: "private or special-use address"},
		{name: "a national registry at a private address", redirect: "https://" + referralNational + "/ip/" + address, nationalAddress: "10.0.0.8", reason: "private or special-use address"},
		{name: "a national registry at a private IPv6 address", redirect: "https://" + referralNational + "/ip/" + address, nationalAddress: "fd00::8", reason: "private or special-use address"},
		{name: "an unlisted server behind a national registry", redirect: "https://" + referralNational + "/ip/" + address, nationalRedirect: "https://" + referralUnlisted + "/ip/" + address, reason: "not selected by the registry"},
	} {
		t.Run(check.name, func(t *testing.T) {
			f := newReferralRegistries(t)
			f.redirect, f.nationalRedirect = check.redirect, check.nationalRedirect
			if check.nationalAddress != "" {
				f.resolver[referralNational] = check.nationalAddress
			}
			result, err := f.client.Lookup(context.Background(), address)
			if err == nil || result.Status != "unavailable" || !strings.Contains(result.Message, "redirect target is not an allowed HTTPS endpoint") || !strings.Contains(result.Message, check.reason) {
				t.Fatalf("lookup = %+v, %v; want a refused redirect: %s", result, err, check.reason)
			}
			want := []string{referralIANA, referralRegional}
			if check.nationalRedirect != "" {
				want = append(want, referralNational)
			}
			if got := f.contacted(); !slices.Equal(got, want) {
				t.Fatalf("contacted %v, want %v", got, want)
			}
		})
	}
}

// IANA's bootstrap document comes from IANA alone. A redirect of it to a
// national registry is refused.
func TestBootstrapIsNotReadFromNationalRegistries(t *testing.T) {
	f := newReferralRegistries(t)
	f.client.BootstrapIPv4URL = "https://" + referralRegional + "/rdap/ipv4.json"
	f.redirect = "https://" + referralNational + "/ipv4.json"
	result, err := f.client.Lookup(context.Background(), "200.160.0.1")
	if err == nil || result.Status != "unavailable" || !strings.Contains(result.Message, "not selected by the registry") {
		t.Fatalf("lookup with a redirected bootstrap = %+v, %v", result, err)
	}
	if got, want := f.contacted(), []string{referralRegional}; !slices.Equal(got, want) {
		t.Fatalf("contacted %v, want %v", got, want)
	}
}

// Every entry of the fixed list is an authority as redirect targets are
// compared: HTTPS, in lower case, without a default port or a path.
func TestNationalRegistriesAreCanonicalAuthorities(t *testing.T) {
	for _, registry := range nationalRegistries {
		if got, err := canonicalAuthority(mustURL(t, registry)); err != nil || got != registry {
			t.Errorf("national registry %q = %q, %v", registry, got, err)
		}
	}
}
