package regexnfa

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	// maxListedAddresses is the number of IPv4 addresses up to which
	// [NFA.Targets] lists them. It allows for eight /24 networks.
	maxListedAddresses = 2048
	// maxMatchedAddresses is the number of IPv4 addresses, those of a /8 network,
	// above which an expression is not applied to addresses. "^[0-9]+\." is meant
	// for names such as 123.example, but matches every address.
	maxMatchedAddresses = 1 << 24
)

// Sets of characters, by which Targets recognizes what an expression is for.
var (
	colon      = classOf(":")
	hexLetters = classOf("abcdef")
	letters    = classOf("abcdefghijklmnopqrstuvwxyz")
	ipv6       = classOf("0123456789abcdef:")
)

// classOf returns the [State.Class] for some characters of the [Alphabet].
func classOf(characters string) uint64 {
	var class uint64
	for _, c := range characters {
		class |= 1 << strings.IndexRune(Alphabet, c)
	}
	return class
}

// Targets tells what an expression has to be compared with.
type Targets struct {
	// Names is true if the expression applies to domain names.
	Names bool
	// IPv4 is true if the expression applies to IPv4 addresses in text form, and
	// Addresses does not list them.
	IPv4 bool
	// IPv6 is true if the expression applies to IPv6 addresses in text form.
	IPv6 bool
	// Addresses lists all matching IPv4 addresses if there are only a few.
	Addresses []netip.Addr
}

// Targets determines whether the expression is meant for names or addresses.
//
// Every expression that can match a name applies to names, with one exception: if
// it is meant for addresses, as described below, and matches between 1 and 2,048
// IPv4 addresses, it applies only to these. They are listed, so that a caller can look them up in a hash table.
//
// An expression applies to IPv4 addresses only if it contains no letters and
// matches at most as many as a /8 network has, and to IPv6 addresses only if it
// contains a colon and no letters beyond f. "ad" therefore does not match
// 2001:db8::ad. The wildcard '.' does not count as a letter or colon.
//
// The matcher package calls Targets for each regular expression when it compiles
// a rule set. This can take a few milliseconds per expression without letters.
func (n *NFA) Targets() Targets {
	var named uint64
	for _, s := range n.States {
		if s.Class != AnyCharacter {
			named |= s.Class
		}
	}
	t := Targets{Names: n.matchesUsing(AnyCharacter &^ colon)}
	if named&colon != 0 && named&letters&^hexLetters == 0 {
		t.IPv6 = n.matchesUsing(ipv6)
	}
	if named&letters != 0 && !t.IPv6 {
		return t
	}

	c := &addressCounter{nfa: n, counts: make(map[string]int64)}
	start := n.closure([]uint32{n.Start})
	if n.OpenEnd && n.accepts(start) {
		start = matchedAll
	}
	switch count := c.count(0, start); {
	case count == 0 || count > maxMatchedAddresses:
	case count > maxListedAddresses:
		t.IPv4 = true
	default:
		t.Addresses = c.list(nil, 0, start, "")
		t.Names = false
	}
	return t
}

// addressCounter finds the IPv4 addresses that an NFA matches. How many match
// after some octets depends only on their number and the states of the NFA, so
// that a few counts suffice instead of trying four billion addresses.
type addressCounter struct {
	nfa    *NFA
	counts map[string]int64
}

// matchedAll stands for the states of an NFA that has accepted already, whatever
// follows.
var matchedAll = []uint32{}

// count returns how many addresses match whose first octets led to set.
func (c *addressCounter) count(octets int, set []uint32) int64 {
	switch {
	case set == nil:
		return 0
	case len(set) == 0: // matchedAll
		return 1 << (8 * (4 - octets))
	case octets == 4:
		if c.nfa.accepts(set) {
			return 1
		}
		return 0
	}
	key := fmt.Sprint(octets, set)
	total, known := c.counts[key]
	if !known {
		for value := range 256 {
			total += c.count(octets+1, c.read(set, octetText(octets, value)))
		}
		c.counts[key] = total
	}
	return total
}

// list appends the addresses that count has counted to dst. The prefix parameter
// is the text of the octets that led to set.
func (c *addressCounter) list(dst []netip.Addr, octets int, set []uint32, prefix string) []netip.Addr {
	if c.count(octets, set) == 0 {
		return dst
	}
	if octets == 4 {
		return append(dst, netip.MustParseAddr(prefix))
	}
	for value := range 256 {
		text := octetText(octets, value)
		dst = c.list(dst, octets+1, c.read(set, text), prefix+text)
	}
	return dst
}

// octetText returns the text of an octet with the dot that follows it.
func octetText(index, value int) string {
	text := strconv.Itoa(value)
	if index < 3 {
		text += "."
	}
	return text
}

// read returns the states after reading text from set, nil if no match is
// possible any more, and matchedAll if the match is certain.
func (c *addressCounter) read(set []uint32, text string) []uint32 {
	if len(set) == 0 {
		return set
	}
	for i := range len(text) {
		bit := uint64(1) << strings.IndexByte(Alphabet, text[i])
		var next []uint32
		for _, id := range set {
			if c.nfa.States[id].Class&bit != 0 {
				next = append(next, c.nfa.States[id].To)
			}
		}
		if next == nil {
			return nil
		}
		set = c.nfa.closure(next)
		if c.nfa.OpenEnd && c.nfa.accepts(set) {
			return matchedAll
		}
	}
	return set
}

// accepts reports whether set contains an accepting state.
func (n *NFA) accepts(set []uint32) bool {
	return slices.ContainsFunc(set, func(id uint32) bool { return n.States[id].Accept })
}

// matchesUsing reports whether a text of only the given characters can match.
func (n *NFA) matchesUsing(characters uint64) bool {
	seen := make([]bool, len(n.States))
	stack := []uint32{n.Start}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		s := n.States[id]
		if s.Accept {
			return true
		}
		stack = append(stack, s.Epsilon...)
		if s.Class&characters != 0 {
			stack = append(stack, s.To)
		}
	}
	return false
}
