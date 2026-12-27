// Package regexnfa translates regular expressions of filter lists into small
// nondeterministic finite automata (NFAs) over the characters of DNS names and
// IP addresses.
//
// It is a separate package because two others need it: listparser checks with
// [Parse] and [NFA.Check] whether a rule is usable, and automaton turns the NFAs
// into a DFA.
//
// Expressions use the syntax of Go's regexp package. Lookarounds and
// backreferences are not regular and do not exist there; the word boundaries \b
// and \B are not supported. An expression is searched anywhere in the text,
// unless '^' or '$' anchors it. Upper and lower case are the same.
//
// Example usage:
//
//	n, err := regexnfa.Parse(`^ads[0-9]+\.`)
//	if err != nil { ... }
//	err = n.Check(2000)
package regexnfa

import (
	"errors"
	"fmt"
	"regexp/syntax"
	"slices"
	"strings"
)

// Alphabet lists the characters that an NFA can read. The position of a
// character is its bit in [State.Class]. The colon occurs in IPv6 addresses only.
const Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-._:"

// AnyCharacter is the [State.Class] that contains the whole [Alphabet].
const AnyCharacter uint64 = 1<<len(Alphabet) - 1

// maxSize limits the number of elements of an expression after its repetitions
// are written out, so that "(.{100}){10}" does not exhaust memory.
const maxSize = 2000

// ErrNoName is returned for expressions that match no domain name, such as
// "^https://" or "^192\.0\.2\.1:443$".
var ErrNoName = errors.New("regular expression cannot match a domain name")

// State is one state of an [NFA].
type State struct {
	Epsilon []uint32 // targets of the transitions that read nothing
	Class   uint64   // characters that lead to To, as a bit set over Alphabet
	To      uint32   // valid if Class is not 0
	Accept  bool
}

// NFA is the automaton for one regular expression. It contains only states that
// can take part in a match.
type NFA struct {
	States []State
	Start  uint32
	Shape
}

// Shape describes at which ends an expression is open.
//
// Use it to choose expressions for a common DFA: those of different shapes
// multiply each other's states.
type Shape struct {
	// OpenStart is true if a match may begin after the start of the text.
	OpenStart bool
	// OpenEnd is true if anything may follow every match. The NFA then accepts as
	// soon as it has found one, instead of at the end of the text. Not having to
	// remember earlier matches keeps DFAs of many expressions small.
	OpenEnd bool
}

// node is a position in a compiled expression, together with what is known there
// about the ends of the text.
type node struct {
	pc uint32
	at textEnds
}

// textEnds tells at which ends of the text a position in the expression is.
type textEnds uint8

const (
	atStart textEnds = 1 << iota // nothing has been read yet
	atEnd                        // '$' was passed, so nothing may follow
)

// builder translates a compiled expression into an NFA.
type builder struct {
	prog  *syntax.Prog
	nfa   *NFA
	ids   map[node]uint32
	queue []node
	open  []uint32 // accepting states that anything may follow
}

// Parse constructs the NFA for a regular expression.
//
// The expr parameter is the expression without enclosing slashes. Parse returns
// [ErrNoName] if no text over the [Alphabet] can match, and a descriptive error
// if expr is empty, invalid, too long, or uses an unsupported construct. It does
// not limit the size of the resulting DFA; call [NFA.Check] for that.
func Parse(expr string) (*NFA, error) {
	prog, err := compile(expr)
	if err != nil {
		return nil, err
	}
	n := &NFA{}
	b := &builder{prog: prog, nfa: n, ids: make(map[node]uint32)}
	n.Start = n.addState()
	first := b.state(node{uint32(prog.Start), atStart}) //nolint:gosec // index into prog.Inst
	later := b.state(node{uint32(prog.Start), 0})       //nolint:gosec // index into prog.Inst
	for len(b.queue) > 0 {
		next := b.queue[0]
		b.queue = b.queue[1:]
		if err := b.translate(next); err != nil {
			return nil, err
		}
	}

	// Skip any number of characters before the match, unless '^' forbids it.
	n.addEpsilon(n.Start, first)
	n.OpenStart = n.liveStates()[later]
	if n.OpenStart {
		loop := n.addState()
		n.addClass(n.Start, AnyCharacter, loop)
		n.addClass(loop, AnyCharacter, loop)
		n.addEpsilon(loop, later)
	}

	live := n.liveStates()
	if !live[n.Start] {
		return nil, ErrNoName
	}
	accepting := 0
	for _, s := range n.States {
		if s.Accept {
			accepting++
		}
	}
	n.OpenEnd = len(b.open) == accepting
	if !n.OpenEnd {
		// Some matches must reach the end, so the others have to read up to it.
		for _, id := range b.open {
			n.addClass(id, AnyCharacter, id)
		}
	}
	return n.keep(live), nil
}

// compile parses expr and rejects oversized expressions before it expands their
// repetitions.
func compile(expr string) (*syntax.Prog, error) {
	if expr == "" {
		return nil, errors.New("empty regular expression")
	}
	parsed, err := syntax.Parse(expr, syntax.Perl|syntax.FoldCase)
	if err != nil {
		return nil, fmt.Errorf("unsupported regular expression: %w", err)
	}
	if size(parsed) > maxSize {
		return nil, fmt.Errorf("regular expression exceeds %d elements", maxSize)
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return nil, fmt.Errorf("unsupported regular expression: %w", err)
	}
	return prog, nil
}

// size counts the elements of re with repetitions written out. The parser limits
// nested repetitions to 1000 in total, so the result cannot overflow.
func size(re *syntax.Regexp) int {
	total := 1
	if re.Op == syntax.OpLiteral {
		total = len(re.Rune)
	}
	for _, sub := range re.Sub {
		total += size(sub)
	}
	if re.Op == syntax.OpRepeat {
		total *= max(re.Min, re.Max, 1)
	}
	return total
}

// state returns the NFA state for a node and queues new nodes for translation.
func (b *builder) state(at node) uint32 {
	id, ok := b.ids[at]
	if !ok {
		id = b.nfa.addState()
		b.ids[at] = id
		b.queue = append(b.queue, at)
	}
	return id
}

// translate adds the transitions that leave a node.
func (b *builder) translate(from node) error {
	id := b.ids[from]
	inst := &b.prog.Inst[from.pc]
	switch inst.Op {
	case syntax.InstAlt, syntax.InstAltMatch:
		b.nfa.addEpsilon(id, b.state(node{inst.Out, from.at}))
		b.nfa.addEpsilon(id, b.state(node{inst.Arg, from.at}))
	case syntax.InstCapture, syntax.InstNop:
		b.nfa.addEpsilon(id, b.state(node{inst.Out, from.at}))
	case syntax.InstEmptyWidth:
		return b.translateAnchor(id, from, inst)
	case syntax.InstMatch:
		b.nfa.States[id].Accept = true
		if from.at&atEnd == 0 {
			b.open = append(b.open, id)
		}
	case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
		if from.at&atEnd != 0 {
			return nil
		}
		var class uint64
		for i, r := range Alphabet {
			if inst.MatchRune(r) {
				class |= 1 << i
			}
		}
		if class != 0 {
			b.nfa.addClass(id, class, b.state(node{inst.Out, 0}))
		}
	case syntax.InstFail:
	}
	return nil
}

// translateAnchor adds the transition for '^' or '$'. Names have no line breaks,
// so the anchors for lines and for the text are the same.
func (b *builder) translateAnchor(id uint32, from node, inst *syntax.Inst) error {
	switch syntax.EmptyOp(inst.Arg) { //nolint:gosec // Arg holds an EmptyOp here
	case syntax.EmptyBeginLine, syntax.EmptyBeginText:
		if from.at&atStart == 0 {
			return nil
		}
	case syntax.EmptyEndLine, syntax.EmptyEndText:
		from.at |= atEnd
	default:
		return errors.New("unsupported regular expression: word boundary")
	}
	b.nfa.addEpsilon(id, b.state(node{inst.Out, from.at}))
	return nil
}

func (n *NFA) addState() uint32 {
	n.States = append(n.States, State{})
	return uint32(len(n.States) - 1) //nolint:gosec // bounded by maxSize
}

func (n *NFA) addEpsilon(from, to uint32) {
	n.States[from].Epsilon = append(n.States[from].Epsilon, to)
}

func (n *NFA) addClass(from uint32, class uint64, to uint32) {
	n.States[from].Class, n.States[from].To = class, to
}

// liveStates reports for each state whether an accepting state can be reached.
func (n *NFA) liveStates() []bool {
	predecessors := make([][]uint32, len(n.States))
	live := make([]bool, len(n.States))
	var stack []uint32
	for i, s := range n.States {
		id := uint32(i) //nolint:gosec // bounded by maxSize
		for _, to := range s.Epsilon {
			predecessors[to] = append(predecessors[to], id)
		}
		if s.Class != 0 {
			predecessors[s.To] = append(predecessors[s.To], id)
		}
		if s.Accept {
			live[id] = true
			stack = append(stack, id)
		}
	}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, from := range predecessors[id] {
			if !live[from] {
				live[from] = true
				stack = append(stack, from)
			}
		}
	}
	return live
}

// keep returns a copy of n without the states that are not live. They would keep
// a DFA reading although no match is possible any more.
func (n *NFA) keep(live []bool) *NFA {
	result := &NFA{Shape: n.Shape}
	newID := make([]uint32, len(n.States))
	for id, isLive := range live {
		if isLive {
			newID[id] = result.addState()
		}
	}
	for id, s := range n.States {
		if !live[id] {
			continue
		}
		kept := State{Accept: s.Accept}
		for _, to := range s.Epsilon {
			if live[to] {
				kept.Epsilon = append(kept.Epsilon, newID[to])
			}
		}
		if s.Class != 0 && live[s.To] {
			kept.Class, kept.To = s.Class, newID[s.To]
		}
		result.States[newID[id]] = kept
	}
	result.Start = newID[n.Start]
	return result
}

// Check reports whether the expression is suitable for matching domain names.
//
// The maxStates parameter limits the number of states that a DFA for this
// expression alone needs before minimization. Check returns [ErrNoName] if only
// texts with a colon match, and a descriptive error if the limit is exceeded.
//
// Parsers call it for each rule, so that a single unsuitable one can be skipped
// instead of making the compile of a whole rule set fail.
func (n *NFA) Check(maxStates int) error {
	if !n.matchesName() {
		return ErrNoName
	}
	seen := make(map[string]bool)
	var queue [][]uint32
	add := func(from []uint32) {
		set := n.closure(from)
		key := fmt.Sprint(set)
		if !seen[key] {
			seen[key] = true
			queue = append(queue, set)
		}
	}
	add([]uint32{n.Start})
	for len(queue) > 0 {
		if len(seen) > maxStates {
			return fmt.Errorf("regular expression needs more than %d DFA states", maxStates)
		}
		set := queue[0]
		queue = queue[1:]
		for _, targets := range n.moves(set) {
			add(targets)
		}
	}
	return nil
}

// matchesName reports whether an accepting state can be reached without reading
// a colon.
func (n *NFA) matchesName() bool {
	colon := uint64(1) << strings.IndexByte(Alphabet, ':')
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
		if s.Class&^colon != 0 {
			stack = append(stack, s.To)
		}
	}
	return false
}

// moves returns the different sets of states that single characters lead to from
// set.
func (n *NFA) moves(set []uint32) [][]uint32 {
	var result [][]uint32
	for i := range len(Alphabet) {
		bit := uint64(1) << i
		var targets []uint32
		for _, id := range set {
			if n.States[id].Class&bit != 0 {
				targets = append(targets, n.States[id].To)
			}
		}
		if targets != nil && !slices.ContainsFunc(result, func(r []uint32) bool { return slices.Equal(r, targets) }) {
			result = append(result, targets)
		}
	}
	return result
}

// closure returns the sorted states reachable from the given ones without
// reading a character.
func (n *NFA) closure(from []uint32) []uint32 {
	seen := make([]bool, len(n.States))
	var set []uint32
	stack := slices.Clone(from)
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		set = append(set, id)
		stack = append(stack, n.States[id].Epsilon...)
	}
	slices.Sort(set)
	return set
}
