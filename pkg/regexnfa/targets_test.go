package regexnfa

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"testing"
)

// TestTargets verifies that a regular expression affects what its author meant,
// so that a rule for names does not block a large part of all IP addresses.
//
// This test covers the classification of expressions in the regexnfa package.
//
// It asserts for expressions of real lists and for risky ones whether they apply
// to names, IPv4, and IPv6 addresses, and how many addresses are listed.
func TestTargets(t *testing.T) {
	tests := []struct {
		name, expr  string
		names       bool
		ipv4, ipv6  bool
		listedCount int
	}{
		{"few addresses", `^192\.0\.2\.(18[7-9]|19[0-2])$`, false, false, false, 6},
		{"network", `^192\.0\.2\.\d{1,3}`, false, false, false, 256},
		{"open end includes longer octets", `^94\.242\.247\.(2[0-9]|3[0-2])`, false, false, false, 69},
		{"missing start anchor", `62.76.25.2(7|8)`, false, false, false, 4},
		{"eight networks are listed", `^192\.0\.[0-7]\.`, false, false, false, 2048},
		{"nine networks are not", `^192\.0\.[0-8]\.`, true, true, false, 0},
		{"network of size 8", `^10\.`, true, true, false, 0},
		{"two networks of size 8", `^1[01]\.`, true, false, false, 0},
		{"names of digits", `^[0-9]+\.`, true, false, false, 0},
		{"everything", `.*`, true, false, false, 0},
		{"empty match", `1*`, true, false, false, 0},
		{"names with letters", `^(a|c)\.[0-9a-f]{56}\.com$`, true, false, false, 0},
		{"letters that occur in IPv6 addresses", `ad`, true, false, false, 0},
		{"IPv6 network", `^2001:db8:`, false, false, true, 0},
		{"IPv6 network or few IPv4 addresses", `^(fd00:|192\.0\.2\.1$)`, false, false, true, 1},
		{"name or IPv4 address", `^(ads|192\.0\.2\.1$)`, true, false, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := Parse(tt.expr)
			if err != nil {
				t.Fatalf("Parse error: %v", err)
			}
			got := n.Targets()
			if got.Names != tt.names || got.IPv4 != tt.ipv4 || got.IPv6 != tt.ipv6 || len(got.Addresses) != tt.listedCount {
				t.Errorf("Targets() = names %v, IPv4 %v, IPv6 %v, %d addresses; want %v, %v, %v, %d",
					got.Names, got.IPv4, got.IPv6, len(got.Addresses), tt.names, tt.ipv4, tt.ipv6, tt.listedCount)
			}
		})
	}
}

// TestTargetsListsExactlyTheMatchingAddresses verifies that no address is blocked
// that the expression does not match, and that none is missed.
//
// This test covers the list of addresses that the regexnfa package generates.
//
// It asserts that every listed address matches with Go's regexp package, and that
// every matching address in the neighborhood of the listed ones is listed.
func TestTargetsListsExactlyTheMatchingAddresses(t *testing.T) {
	for _, expr := range []string{
		`^139\.45\.197\.2(4[0-9]|5[0-4])`, `^88\.208\.22\.[1234]$`, `^94\.242\.247\.(2[0-9]|3[0-2])`,
		`^23\.109\.73\.\d{3}`, `^139\.45\.19[5-7]\.\d{1,3}`, `62.76.25.2(7|8)`, `^1\.2\.(3\.4|44\.)`, `^9\.9\.9\.9`,
	} {
		n, err := Parse(expr)
		if err != nil {
			t.Fatalf("Parse(%q) error: %v", expr, err)
		}
		listed := n.Targets().Addresses
		if len(listed) == 0 {
			t.Errorf("%s: no address listed", expr)
		}
		reference := regexp.MustCompile(expr)
		seen := make(map[netip.Addr]bool)
		for _, addr := range listed {
			if !reference.MatchString(addr.String()) || seen[addr] {
				t.Errorf("%s: %s does not match or is listed twice", expr, addr)
			}
			seen[addr] = true
			first := addr.As4()
			for third := range 256 {
				neighbor := netip.AddrFrom4([4]byte{first[0], first[1], byte(third), first[3]}) //nolint:gosec // below 256
				if reference.MatchString(neighbor.String()) && !slices.Contains(listed, neighbor) {
					t.Fatalf("%s: %s is missing", expr, neighbor)
				}
			}
			for fourth := range 256 {
				neighbor := netip.AddrFrom4([4]byte{first[0], first[1], first[2], byte(fourth)}) //nolint:gosec // below 256
				if reference.MatchString(neighbor.String()) && !slices.Contains(listed, neighbor) {
					t.Fatalf("%s: %s is missing", expr, neighbor)
				}
			}
		}
	}
}

// TestCountAgreesWithEnumeration verifies the counting that decides whether a rule
// is applied to addresses at all.
//
// This test covers the address counter in the regexnfa package.
//
// It asserts that the count below 10.20 equals the number of addresses there that
// match with Go's regexp package.
func TestCountAgreesWithEnumeration(t *testing.T) {
	for _, expr := range []string{`^10\.20\.\d\.`, `^10\.20\.(1|2.)\.[05]`, `^10\.20\..*7$`, `^10\.20\.1?1?\.\d+$`} {
		n, err := Parse(expr)
		if err != nil {
			t.Fatalf("Parse(%q) error: %v", expr, err)
		}
		reference := regexp.MustCompile(expr)
		want := int64(0)
		for third := range 256 {
			for fourth := range 256 {
				if reference.MatchString(fmt.Sprintf("10.20.%d.%d", third, fourth)) {
					want++
				}
			}
		}
		c := &addressCounter{nfa: n, counts: make(map[string]int64)}
		if got := c.count(0, n.closure([]uint32{n.Start})); got != want {
			t.Errorf("%s: count = %d, want %d", expr, got, want)
		}
	}
}

// TestCheckAcceptsAddressExpressions verifies that users can write regular
// expressions for IPv6 addresses, while expressions with a port are still skipped.
//
// This test covers the validation in the regexnfa package.
//
// It asserts the result of Check for both.
func TestCheckAcceptsAddressExpressions(t *testing.T) {
	for expr, want := range map[string]error{
		`^2001:db8:`:             nil,
		`^192\.0\.2\.[12]$`:      nil,
		`^192\.0\.2\.[12]:443$`:  ErrNoTarget,
		`^\[2001:db8::1\]:443$`:  ErrNoTarget,
		`^https:\/\/192\.0\.2\.`: ErrNoTarget,
	} {
		n, err := Parse(expr)
		if err == nil {
			err = n.Check(2000)
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: error = %v, want %v", expr, err, want)
		}
	}
}
