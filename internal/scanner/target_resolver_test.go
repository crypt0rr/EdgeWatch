package scanner

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
)

// dnsAnswer is one answer of testNameServer: an address, or only a result code.
type dnsAnswer struct {
	address string
	code    dnsmessage.RCode
}

// testNameServer answers A and AAAA queries on a loopback UDP socket and
// returns a resolver that asks only this server.
func testNameServer(t *testing.T, answer func(name string, family dnsmessage.Type) dnsAnswer) targetResolver {
	t.Helper()
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var stopped sync.WaitGroup
	t.Cleanup(func() {
		_ = server.Close()
		stopped.Wait()
	})
	stopped.Go(func() {
		buffer := make([]byte, 1500)
		for {
			size, client, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if err := query.Unpack(buffer[:size]); err != nil || len(query.Questions) != 1 {
				t.Errorf("unreadable DNS query: %v", err)
				continue
			}
			question := query.Questions[0]
			result := answer(question.Name.String(), question.Type)
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionDesired: true, RecursionAvailable: true, RCode: result.code},
				Questions: query.Questions,
			}
			if ip := net.ParseIP(result.address); ip != nil {
				header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: question.Class, TTL: 60}
				if question.Type == dnsmessage.TypeA {
					reply.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte(ip.To4())}}}
				} else {
					reply.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AAAAResource{AAAA: [16]byte(ip.To16())}}}
				}
			}
			packed, err := reply.Pack()
			if err != nil {
				t.Errorf("DNS reply: %v", err)
				continue
			}
			_, _ = server.WriteTo(packed, client)
		}
	})
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", server.LocalAddr().String())
	}
	return targetResolver{resolver: func(strict bool) Resolver {
		return &net.Resolver{PreferGo: true, StrictErrors: strict, Dial: dial}
	}}
}

func TestTargetResolverReportsAFailedAddressFamily(t *testing.T) {
	t.Parallel()
	const v4, v6, other = "192.0.2.10", "2001:db8::10", "192.0.2.99"
	failed := dnsAnswer{code: dnsmessage.RCodeServerFailure}
	missing := dnsAnswer{code: dnsmessage.RCodeNameError}
	none := dnsAnswer{}
	for _, test := range []struct {
		name string
		// a and aaaa are the answers for edge.example. Any other name, as in
		// a search domain with a wildcard record, gets another address.
		a, aaaa   dnsAnswer
		want      []string
		wantError bool
	}{
		{name: "both families", a: dnsAnswer{address: v4}, aaaa: dnsAnswer{address: v6}, want: []string{v4, v6}},
		{name: "no AAAA records", a: dnsAnswer{address: v4}, aaaa: none, want: []string{v4}},
		{name: "AAAA fails", a: dnsAnswer{address: v4}, aaaa: failed, want: []string{v4}, wantError: true},
		{name: "A fails", a: failed, aaaa: dnsAnswer{address: v6}, want: []string{v6}, wantError: true},
		{name: "both fail", a: failed, aaaa: failed, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			resolver := testNameServer(t, func(name string, family dnsmessage.Type) dnsAnswer {
				if name != "edge.example." {
					return dnsAnswer{address: map[dnsmessage.Type]string{dnsmessage.TypeA: other}[family]}
				}
				if family == dnsmessage.TypeA {
					return test.a
				}
				return test.aaaa
			})
			ips, err := resolver.LookupIP(context.Background(), "ip", "edge.example")
			if (err != nil) != test.wantError {
				t.Fatalf("lookup error = %v, want an error: %t", err, test.wantError)
			}
			var got []string
			for _, ip := range ips {
				got = append(got, ip.String())
			}
			slices.Sort(got)
			if !slices.Equal(got, test.want) {
				t.Fatalf("lookup = %v, want %v", got, test.want)
			}
		})
	}

	t.Run("a repeated lookup finds the family", func(t *testing.T) {
		t.Parallel()
		resolver := targetResolver{resolver: func(strict bool) Resolver {
			if strict {
				return failingResolver{err: &net.DNSError{Err: "server misbehaving", IsTemporary: true}}
			}
			return fakeResolver{ips: []net.IP{net.ParseIP(v4), net.ParseIP(v6)}}
		}}
		ips, err := resolver.LookupIP(context.Background(), "ip", "edge.example")
		if err != nil || len(ips) != 2 {
			t.Fatalf("lookup = %v, %v; want both families", ips, err)
		}
	})

	t.Run("an unknown name", func(t *testing.T) {
		t.Parallel()
		resolver := testNameServer(t, func(string, dnsmessage.Type) dnsAnswer { return missing })
		if ips, err := resolver.LookupIP(context.Background(), "ip", "missing.example"); !isNameNotFound(err) || len(ips) != 0 {
			t.Fatalf("lookup = %v, %v; want a name that was not found", ips, err)
		}
	})

	t.Run("a name that only a search domain has", func(t *testing.T) {
		t.Parallel()
		// The name itself does not exist, so the repetition may continue to
		// the search domains; a name without a dot starts there.
		var mu sync.Mutex
		var asked []string
		resolver := testNameServer(t, func(name string, _ dnsmessage.Type) dnsAnswer {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, strings.ToLower(name))
			return missing
		})
		for _, name := range []string{"edge.lab", "edge"} {
			if ips, err := resolver.lookupAnswered(context.Background(), "ip", name); !isNameNotFound(err) || len(ips) != 0 {
				t.Fatalf("lookup of %s = %v, %v; want a name that was not found", name, ips, err)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Contains(asked, "edge.lab.") || !slices.Contains(asked, "edge.") {
			t.Fatalf("queries = %v, want both names", asked)
		}
	})

	t.Run("a canceled lookup", func(t *testing.T) {
		t.Parallel()
		resolver := testNameServer(t, func(string, dnsmessage.Type) dnsAnswer { return failed })
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if ips, err := resolver.LookupIP(ctx, "ip", "edge.example"); err == nil || len(ips) != 0 {
			t.Fatalf("lookup = %v, %v; want an error", ips, err)
		}
	})
}

// A name whose AAAA lookup fails keeps its IPv4 address in the plan, with the
// failure next to it, for Nmap and for Naabu.
func TestPlanKeepsTheAnsweredFamilyAndRecordsTheFailedOne(t *testing.T) {
	t.Parallel()
	n := NewWithNaabu("missing-nmap", "missing-naabu")
	if err := n.SetTargetExclusions([]string{}); err != nil {
		t.Fatal(err)
	}
	n.Resolver = testNameServer(t, func(_ string, family dnsmessage.Type) dnsAnswer {
		if family == dnsmessage.TypeA {
			return dnsAnswer{address: "192.0.2.10"}
		}
		return dnsAnswer{code: dnsmessage.RCodeServerFailure}
	})
	for name, protocol := range map[string]*config.Protocol{
		"nmap":  {Ports: "443", Mode: "connect"},
		"naabu": {Engine: config.EngineNaabuNmap, Ports: config.NaabuFullPortExpression, Naabu: &config.NaabuOptions{ScanType: "connect"}},
	} {
		plan, err := n.Plan(context.Background(), config.NormalizeJob(config.Job{Name: name, Targets: []string{"edge.example"}, MaxExpandedHosts: 4, TCP: protocol}))
		if err != nil {
			t.Fatalf("%s plan: %v", name, err)
		}
		if len(plan.Units) != 1 || !slices.Equal(plan.Units[0].Addresses, []string{"192.0.2.10"}) || !slices.Equal(plan.DNS["edge.example"], []string{"192.0.2.10"}) {
			t.Fatalf("%s plan units = %#v, DNS = %v; want the IPv4 address", name, plan.Units, plan.DNS)
		}
		if want := []model.TargetCoverageFailure{{Target: "edge.example", Reason: model.TargetFailurePartialLookup}}; !slices.Equal(plan.TargetFailures, want) {
			t.Fatalf("%s plan failures = %#v, want %#v", name, plan.TargetFailures, want)
		}
	}
}
