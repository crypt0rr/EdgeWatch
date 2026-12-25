package scanner

import (
	"context"
	"errors"
	"net"
	"strings"
)

// targetResolver looks up the addresses of a DNS target. net.Resolver asks for
// the A and AAAA records of a name together, and when one query fails while the
// other is answered, it returns the answer without an error. A scan would then
// report every finding on the missing addresses as over. This resolver returns
// both the addresses that were found and the error of the failed query.
//
// Asking for each family on its own would be wrong: the AAAA query of a name
// that has only A records would continue to the DNS search domains of the host
// and could find the address of another host there.
type targetResolver struct {
	// resolver returns the resolver of the host. A strict one fails when any
	// query fails, and the other one returns whatever is answered.
	resolver func(strict bool) Resolver
}

func newTargetResolver() targetResolver {
	return targetResolver{resolver: func(strict bool) Resolver { return &net.Resolver{StrictErrors: strict} }}
}

func (r targetResolver) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	ips, err := r.resolver(true).LookupIP(ctx, network, host)
	if err == nil || ctx.Err() != nil || isNameNotFound(err) {
		return ips, err
	}
	found, foundErr := r.lookupAnswered(ctx, network, host)
	if foundErr != nil || len(found) == 0 {
		return nil, err
	}
	if hasBothFamilies(found) {
		// The query that failed before was answered this time.
		return found, nil
	}
	return found, err
}

// lookupAnswered returns the addresses of whichever queries are answered. A
// name whose own queries all fail must not be looked up in the search domains:
// a wildcard record there answers for any name, and the scan would cover a host
// that is not a target. So a name with a dot is looked up in them only when its
// name server says that the name itself does not exist.
func (r targetResolver) lookupAnswered(ctx context.Context, network, host string) ([]net.IP, error) {
	if name := strings.TrimSuffix(host, "."); strings.Contains(name, ".") {
		ips, err := r.resolver(false).LookupIP(ctx, network, name+".")
		if err == nil || !isNameNotFound(err) {
			return ips, err
		}
	}
	return r.resolver(false).LookupIP(ctx, network, host)
}

func isNameNotFound(err error) bool {
	var lookupErr *net.DNSError
	return errors.As(err, &lookupErr) && lookupErr.IsNotFound
}

func hasBothFamilies(ips []net.IP) bool {
	var v4, v6 bool
	for _, ip := range ips {
		if ip.To4() != nil {
			v4 = true
		} else {
			v6 = true
		}
	}
	return v4 && v6
}
