package isle

import "net/netip"

// Internal returns the address ranges that are not the public Internet, for
// Egress.Deny: private, shared, loopback, link-local, multicast and reserved
// ranges, those that embed an IPv4 address in an IPv6 one, and with them the
// metadata services of the cloud providers. A machine's own public address is
// not among them.
func Internal() []netip.Prefix {
	list := make([]netip.Prefix, len(internal))
	for i, s := range internal {
		list[i] = netip.MustParsePrefix(s)
	}
	return list
}

var internal = [...]string{
	"0.0.0.0/8",       // this network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // shared: carriers, Tailscale, a metadata service
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local, metadata services
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // protocol assignments, a metadata service
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // 6to4 relays
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarks
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, broadcast
	"::/128",          // unspecified
	"::1/128",         // loopback
	"::ffff:0:0/96",   // IPv4-mapped
	"64:ff9b::/96",    // NAT64
	"64:ff9b:1::/48",  // local NAT64
	"100::/64",        // discard
	"2001::/32",       // Teredo
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4
	"fc00::/7",        // unique local
	"fe80::/10",       // link-local
	"fec0::/10",       // site-local, deprecated
	"ff00::/8",        // multicast
}
