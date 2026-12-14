package vault

import (
	"context"

	"github.com/fount-labs/fount-mail-vault/wire"
)

// ForceKeyset installs a keyset with no checks, to build a holder that misbehaves.
func (s *Server) ForceKeyset(k *wire.Keyset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keyset = k
}

// SelfCheck runs the self check Run would, which fills in the release and chip.
func (s *Server) SelfCheck(ctx context.Context) error { return s.selfCheck(ctx) }

// ForceSendKeyset installs a send keyset with no checks, to build a holder that misbehaves.
func (s *Server) ForceSendKeyset(k *wire.SendKeyset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sendKeyset = k
}

// RestoreFromPeers runs the restore loop once to completion or until ctx ends.
func (s *Server) RestoreFromPeers(ctx context.Context) { s.restoreLoop(ctx) }

// RegisterHead is this vault's own register head.
func (s *Server) RegisterHead() (version, generation, count uint64, ok bool) {
	h, ok := s.reg.head()
	return h.Version, h.Generation, h.Count, ok
}

// ForceRegisterSwap moves this vault's own register to count next, as a
// change cut short after the first vault took it would.
func (s *Server) ForceRegisterSwap(next uint64) (string, error) {
	h, _ := s.reg.head()
	n := regState{Version: h.Version + 1, Prev: h.hash(), Generation: h.Generation, Key: h.Key, Count: next, Swap: &regSwap{h.Generation, h.Count, next}}
	return s.reg.apply([]regState{h, n})
}

// SyncOnce is one round of the sync loop.
func (s *Server) SyncOnce(ctx context.Context) error {
	_, _, err := s.settle(ctx)
	return err
}

// ShrinkSpent sets every spent class's budget to n, so a test can fill one.
func (s *Server) ShrinkSpent(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.spent {
		p.max = n
	}
}

// MaxSharesPerRecipient is maxSharesPerRecipient.
const MaxSharesPerRecipient = maxSharesPerRecipient

// BeforeCombine sets a hook that runs as each restore attempt begins.
func (s *Server) BeforeCombine(f func()) { s.beforeCombine = f }

// HoldFinishSlots takes every /transfer/finish slot, as that many requests in
// progress would, and returns the function that frees them.
func (s *Server) HoldFinishSlots() func() {
	for range maxFinishing {
		s.finishing <- struct{}{}
	}
	return func() {
		for range maxFinishing {
			<-s.finishing
		}
	}
}
