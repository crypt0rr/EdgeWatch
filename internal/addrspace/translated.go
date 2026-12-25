package addrspace

import "net/netip"

// translatedRanges are the IPv6 ranges whose addresses embed an IPv4 address
// for a NAT64 translator, with the octets that may hold it.
var translatedRanges = []struct {
	prefix netip.Prefix
	places [][4]int
}{
	// The well-known prefix of RFC 6052 is always 96 bits long.
	{prefix: netip.MustParsePrefix("64:ff9b::/96"), places: [][4]int{{12, 13, 14, 15}}},
	// RFC 8215 leaves the length of the translator's prefix in this range to
	// the network. These are the places of RFC 6052 for /48, /56, /64 and
	// /96. The first three step over octet 8.
	{prefix: netip.MustParsePrefix("64:ff9b:1::/48"), places: [][4]int{{6, 7, 9, 10}, {7, 9, 10, 11}, {9, 10, 11, 12}, {12, 13, 14, 15}}},
}

// EmbeddedIPv4 returns the IPv4 networks that the addresses of p embed, for
// the IPv6 ranges that are reserved for translation to IPv4: 64:ff9b::/96 and
// 64:ff9b:1::/48. It returns nil for a prefix outside both ranges. It does
// not know the prefix that a network took from its own addresses.
//
// An address of 64:ff9b:1::/48 does not tell where its IPv4 address is, so
// the result has a network for every place that RFC 6052 allows. It ignores
// the value of the octets around such a place, as a translator does. A place
// whose first octet is zero holds padding, because 0.0.0.0/8 is no
// destination; the result has it only when the address holds nothing else.
func EmbeddedIPv4(p netip.Prefix) []netip.Prefix {
	if !p.IsValid() || !p.Addr().Is6() {
		return nil
	}
	var networks []netip.Prefix
	for _, translated := range translatedRanges {
		if !translated.prefix.Overlaps(p) {
			continue
		}
		octets := p.Addr().As16()
		found := false
		for index, place := range translated.places {
			var ipv4 [4]byte
			bits := 0
			for position, octet := range place {
				ipv4[position] = octets[octet]
				bits += min(max(p.Bits()-8*octet, 0), 8)
			}
			last := index == len(translated.places)-1
			if bits >= 8 && ipv4[0] == 0 && (found || !last) {
				continue
			}
			networks = append(networks, netip.PrefixFrom(netip.AddrFrom4(ipv4), bits).Masked())
			found = true
		}
	}
	return networks
}
