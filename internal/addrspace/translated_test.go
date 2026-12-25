package addrspace

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestEmbeddedIPv4(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		prefix string
		want   []netip.Prefix
	}{
		// The well-known prefix has one place for the IPv4 address.
		{prefix: "64:ff9b::a00:1/128", want: prefixes("10.0.0.1/32")},
		{prefix: "64:ff9b::7f00:1/128", want: prefixes("127.0.0.1/32")},
		{prefix: "64:ff9b::/128", want: prefixes("0.0.0.0/32")},
		{prefix: "64:ff9b::c000:200/120", want: prefixes("192.0.2.0/24")},
		{prefix: "64:ff9b::c000:2ff/120", want: prefixes("192.0.2.0/24")},
		{prefix: "64:ff9b::c000:0/99", want: prefixes("192.0.0.0/3")},
		{prefix: "64:ff9b::/96", want: prefixes("0.0.0.0/0")},
		{prefix: "64:ff9b::/64", want: prefixes("0.0.0.0/0")},

		// The local-use range has a place for each prefix length.
		{prefix: "64:ff9b:1:a00:0:100::/128", want: prefixes("10.0.0.1/32")},
		{prefix: "64:ff9b:1:a:0:1::/128", want: prefixes("10.0.0.1/32")},
		{prefix: "64:ff9b:1:0:a:0:100:0/128", want: prefixes("10.0.0.1/32", "1.0.0.0/32")},
		{prefix: "64:ff9b:1::a00:1/128", want: prefixes("10.0.0.1/32")},
		{prefix: "64:ff9b:1:fffe::a00:1/128", want: prefixes("255.254.0.0/32", "254.0.0.0/32", "10.0.0.1/32")},
		{prefix: "64:ff9b:1:808:8:800::/128", want: prefixes("8.8.8.8/32", "8.8.8.0/32", "8.8.0.0/32")},
		{prefix: "64:ff9b:1::/128", want: prefixes("0.0.0.0/32")},
		// The octets around the IPv4 address do not hide it.
		{prefix: "64:ff9b:1:a00:0:100:0:1/128", want: prefixes("10.0.0.1/32")},
		{prefix: "64:ff9b:1:a00:ff00:100::/128", want: prefixes("10.0.0.1/32")},
		// Networks embed networks.
		{prefix: "64:ff9b:1::a00:0/104", want: prefixes("10.0.0.0/8")},
		{prefix: "64:ff9b:1:a00::/64", want: prefixes("10.0.0.0/16", "0.0.0.0/0", "0.0.0.0/0")},
		{prefix: "64:ff9b:1:a00::/56", want: prefixes("10.0.0.0/8", "0.0.0.0/0", "0.0.0.0/0", "0.0.0.0/0")},
		{prefix: "64:ff9b:1::/48", want: prefixes("0.0.0.0/0", "0.0.0.0/0", "0.0.0.0/0", "0.0.0.0/0")},

		// A prefix that holds both ranges embeds every IPv4 address.
		{prefix: "::/0", want: prefixes("0.0.0.0/0", "0.0.0.0/0", "0.0.0.0/0", "0.0.0.0/0", "0.0.0.0/0")},

		// Other addresses embed nothing here.
		{prefix: "10.0.0.1/32"},
		{prefix: "::ffff:10.0.0.1/128"},
		{prefix: "::a00:1/128"},
		{prefix: "2001:db8::a00:1/128"},
		{prefix: "2002:a00:1::/48"},
		{prefix: "64:ff9a::a00:1/128"},
		{prefix: "64:ff9b:0:0:0:1:a00:1/128"},
		{prefix: "64:ff9b:2::a00:1/128"},
	} {
		if got := EmbeddedIPv4(netip.MustParsePrefix(test.prefix)); !reflect.DeepEqual(got, test.want) {
			t.Errorf("EmbeddedIPv4(%s) = %v, want %v", test.prefix, got, test.want)
		}
	}
	if got := EmbeddedIPv4(netip.Prefix{}); got != nil {
		t.Errorf("EmbeddedIPv4(invalid) = %v, want nil", got)
	}
}

func TestEmbeddedIPv4IsFreeForOtherAddresses(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8::1/128")
	if allocs := testing.AllocsPerRun(100, func() { EmbeddedIPv4(prefix) }); allocs != 0 {
		t.Errorf("EmbeddedIPv4 allocates %v times for an address outside the ranges, want 0", allocs)
	}
}
