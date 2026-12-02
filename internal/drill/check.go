// Package drill runs the application failure drills of docs/failure-drills.md
// as two clients of a disposable stand: it sends and reads messages through
// the Gateway while tests/ops/failure_drills.py stops, kills and starts the
// stand's containers, and checks what the clients and the history show
// afterwards.
package drill

import (
	"fmt"

	"github.com/AlexandrKhromov2005/vault-chat/internal/chatload"
)

// Integrity compares a room's history with what the drill sent into it and
// what the peer received, live or by catch-up.
type Integrity struct {
	Messages int `json:"messages"`
	// Duplicates are client message ids stored more than once.
	Duplicates []string `json:"duplicates,omitempty"`
	// Gaps are sequence numbers missing between 1 and the last one.
	Gaps []int64 `json:"gaps,omitempty"`
	// Missing are client message ids the drill sent that are not stored.
	Missing []string `json:"missing,omitempty"`
	// Unexpected are stored client message ids the drill never sent.
	Unexpected []string `json:"unexpected,omitempty"`
	// Unseen are stored message ids the peer never got.
	Unseen []string `json:"unseen,omitempty"`
}

// Problems describes every violation; none means the room is consistent.
func (i Integrity) Problems() []string {
	var problems []string
	add := func(name string, values any, n int) {
		if n > 0 {
			problems = append(problems, fmt.Sprintf("%s: %v", name, values))
		}
	}
	add("stored twice", i.Duplicates, len(i.Duplicates))
	add("sequence gaps", i.Gaps, len(i.Gaps))
	add("sent but not stored", i.Missing, len(i.Missing))
	add("stored but never sent", i.Unexpected, len(i.Unexpected))
	add("never reached the peer", i.Unseen, len(i.Unseen))
	return problems
}

// Reconcile checks history, oldest first, against the client message ids
// sent into the room and the message ids the peer saw.
func Reconcile(history []chatload.Message, sent []string, seen map[string]bool) Integrity {
	result := Integrity{Messages: len(history)}
	wanted := make(map[string]bool, len(sent))
	for _, id := range sent {
		wanted[id] = true
	}
	stored := make(map[string]int, len(history))
	sequences := make(map[int64]bool, len(history))
	var last int64
	for _, m := range history {
		stored[m.ClientID]++
		if stored[m.ClientID] == 2 {
			result.Duplicates = append(result.Duplicates, m.ClientID)
		}
		if stored[m.ClientID] == 1 && !wanted[m.ClientID] {
			result.Unexpected = append(result.Unexpected, m.ClientID)
		}
		if !seen[m.ID] {
			result.Unseen = append(result.Unseen, m.ID)
		}
		sequences[m.Sequence] = true
		last = max(last, m.Sequence)
	}
	for s := int64(1); s <= last; s++ {
		if !sequences[s] {
			result.Gaps = append(result.Gaps, s)
		}
	}
	for _, id := range sent {
		if stored[id] == 0 {
			result.Missing = append(result.Missing, id)
		}
	}
	return result
}
