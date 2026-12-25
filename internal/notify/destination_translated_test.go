package notify

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// translatedDestinations are addresses that embed an IPv4 address for
// translation, with whether a policy that excludes 10.0.0.0/8 refuses them.
var translatedDestinations = map[string]bool{
	// 10.0.0.1 and, for every policy, a loopback, link-local or unspecified
	// address.
	"64:ff9b::a00:1":        true,
	"64:ff9b::7f00:1":       true,
	"64:ff9b::a9fe:a9fe":    true,
	"64:ff9b::":             true,
	"64:ff9b:1::a00:1":      true,
	"64:ff9b:1::7f00:1":     true,
	"64:ff9b:1::":           true,
	"64:ff9b:1:a00:0:100::": true,
	"64:ff9b:1:a:0:1::":     true,
	"64:ff9b:1:0:a:0:100:0": true,
	// Public addresses, and addresses outside the translated ranges.
	"64:ff9b::808:808":        false,
	"64:ff9b:1::808:808":      false,
	"64:ff9b:1:808:8:800::":   false,
	"64:ff9b:2::a00:1":        false,
	"2001:db8::a00:1":         false,
	"2002:a00:1::1":           false,
	"2001:db8:64:ff9b::a00:1": false,
}

func TestDestinationPreflightChecksTheEmbeddedAddress(t *testing.T) {
	policy := destinationTestPolicy(t, "10.0.0.0/8")
	for address, refused := range translatedDestinations {
		useFakeDNS(t, map[string]string{"hooks.example": address})
		for _, destination := range []string{"generic://[" + address + "]:8443/hook", "generic://hooks.example/hook"} {
			if err := policy.check(context.Background(), destination); errors.Is(err, ErrDestinationExcluded) != refused || (err != nil) != refused {
				t.Errorf("check(%s) with the address %s = %v, want refused %t", destination, address, err, refused)
			}
		}
	}
	// A policy without the network keeps only the built-in refusals.
	policy = destinationTestPolicy(t, "192.0.2.0/24")
	if policy.refuses(netip.MustParseAddr("64:ff9b::a00:1")) || !policy.refuses(netip.MustParseAddr("64:ff9b::7f00:1")) {
		t.Error("the embedded address was not checked against the policy's own networks")
	}
}

func TestDestinationResolverChecksTheEmbeddedAddress(t *testing.T) {
	guard := &destinationResolverDial{policy: destinationTestPolicy(t, "10.0.0.0/8")}
	query, request := testDNSQuery(t, 312, "hook.example.", dnsmessage.TypeAAAA)
	for address, refused := range translatedDestinations {
		response := testDNSResponse(t, query, dnsmessage.RCodeSuccess, false, testAAAARecord(t, "hook.example.", address))
		filtered, err := guard.filter(request, response, &blockedDNSNames{})
		if err != nil {
			t.Fatal(err)
		}
		var message dnsmessage.Message
		if err := message.Unpack(filtered); err != nil {
			t.Fatalf("filtered response is malformed: %v", err)
		}
		if got := message.RCode == dnsmessage.RCodeServerFailure; got != refused {
			t.Errorf("the answer %s gave %v, want refused %t", address, message.RCode, refused)
		}
	}
}

func TestDestinationDialChecksTheEmbeddedAddress(t *testing.T) {
	reached := errors.New("the test does not connect")
	for address, refused := range translatedDestinations {
		dialed := ""
		useDestinationSendHooks(t, func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(address)}, nil
		}, func(_ context.Context, _, target string) (net.Conn, error) {
			dialed = target
			return nil, reached
		})
		dialer := destinationAddressDialer{policy: destinationTestPolicy(t, "10.0.0.0/8")}
		for _, host := range []string{"hooks.example", address} {
			dialed = ""
			_, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort(host, "443"))
			if refused && (!errors.Is(err, ErrDestinationExcluded) || dialed != "") {
				t.Errorf("dial %s with the address %s = %v after dialing %q, want it refused", host, address, err, dialed)
			}
			if want := net.JoinHostPort(address, "443"); !refused && (!errors.Is(err, reached) || dialed != want) {
				t.Errorf("dial %s with the address %s = %v after dialing %q, want %s", host, address, err, dialed, want)
			}
		}
	}
}
