package automaton

import (
	"math/bits"

	"github.com/TomTonic/filterlist/pkg/regexnfa"
)

// buildRegexNFA constructs the NFA for a regular expression, which it finds
// anywhere in the input; see [regexnfa.Shape] for how to query the DFA.
func buildRegexNFA(expr string, ruleID uint32) (*nfa, error) {
	parsed, err := regexnfa.Parse(expr)
	if err != nil {
		return nil, err
	}
	n := &nfa{start: int(parsed.Start)}
	for i, s := range parsed.States {
		n.addState()
		n.states[i].epsilon = s.Epsilon
		if s.Accept {
			n.states[i].setAccept(true)
			n.states[i].ruleIDs = []uint32{ruleID}
		}
		if s.Class != 0 {
			n.addClassTrans(i, s.Class, s.To)
		}
	}
	return n, nil
}

// addClassTrans records a transition for each character whose alphabet index is
// set in class. The state must not have other labeled transitions.
func (n *nfa) addClassTrans(from int, class uint64, to uint32) {
	state := &n.states[from]
	switch bits.OnesCount64(class) {
	case AlphabetSize:
		n.addAnyDNSTrans(from, int(to))
	case 1:
		state.literalIndex = byte(bits.TrailingZeros64(class)) //nolint:gosec // below AlphabetSize
		state.literalTo = to
		state.flags |= nfaFlagHasLiteral
	default:
		state.literalTo = to
		state.anyDNSTo = uint32(len(n.classes)) //nolint:gosec // at most one class per state
		state.flags |= nfaFlagHasClass
		n.classes = append(n.classes, class)
	}
}
