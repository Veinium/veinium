package explorer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// MaxReorgDepth bounds a single rollback walk. Deeper divergences (other chain, wiped node) reset the index.
const MaxReorgDepth = 2000

// Syncer keeps the index on the node's main chain.
type Syncer struct {
	RPC      Caller
	Index    *Index
	Log      *log.Logger
	Interval time.Duration
	Batch    int // max blocks applied per step before releasing (keeps pages responsive during catch-up)

	mu        sync.Mutex
	lastErr   string
	lastSync  time.Time
	nodeTip   int64
	reorgs    int
	lastReorg string
}

// SyncStatus describes the sync state.
type SyncStatus struct {
	NodeHeight  int64     `json:"nodeheight"`
	IndexHeight int64     `json:"indexheight"`
	Synced      bool      `json:"synced"`
	LastSync    time.Time `json:"lastsync"`
	LastError   string    `json:"lasterror,omitempty"`
	Reorgs      int       `json:"reorgs"`
	LastReorg   string    `json:"lastreorg,omitempty"`
}

// Status returns the current sync status.
func (s *Syncer) Status() SyncStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	ih := s.Index.Height()
	return SyncStatus{NodeHeight: s.nodeTip, IndexHeight: ih, Synced: ih == s.nodeTip && s.lastErr == "",
		LastSync: s.lastSync, LastError: s.lastErr, Reorgs: s.reorgs, LastReorg: s.lastReorg}
}

func (s *Syncer) logf(f string, a ...any) {
	if s.Log != nil {
		s.Log.Printf(f, a...)
	}
}

// Run syncs until ctx is done.
func (s *Syncer) Run(ctx context.Context) {
	iv := s.Interval
	if iv <= 0 {
		iv = 2 * time.Second
	}
	for {
		more, err := s.Step(ctx)
		s.mu.Lock()
		if err != nil {
			if s.lastErr != err.Error() {
				s.logf("sync: %v", err)
			}
			s.lastErr = err.Error()
		} else {
			s.lastErr = ""
			s.lastSync = time.Now()
		}
		s.mu.Unlock()
		_ = s.Index.Sync()
		wait := iv
		if more && err == nil {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (s *Syncer) blockHash(ctx context.Context, h int64) (string, error) {
	var hash string
	err := s.RPC.Call(ctx, "getblockhash", []any{h}, &hash)
	return hash, err
}

// Step performs one sync round: reorg check then up to Batch new blocks. more=true when not caught up.
func (s *Syncer) Step(ctx context.Context) (more bool, err error) {
	var nodeH int64
	if err := s.RPC.Call(ctx, "getblockcount", nil, &nodeH); err != nil {
		return false, err
	}
	s.mu.Lock()
	s.nodeTip = nodeH
	s.mu.Unlock()

	// 1. genesis check: a different chain behind the same URL resets the index.
	if g, ok := s.Index.Meta(0); ok {
		hash, err := s.blockHash(ctx, 0)
		if err != nil {
			return false, err
		}
		if hash != g.Hash {
			s.logf("sync: node genesis %s differs from index genesis %s: resetting index", hash, g.Hash)
			if err := s.Index.Wipe(); err != nil {
				return false, err
			}
		}
	}
	// 2. reorg: roll back until the indexed tip is on the node's main chain.
	if err := s.rewind(ctx, nodeH); err != nil {
		return false, err
	}
	// 3. extend.
	batch := s.Batch
	if batch <= 0 {
		batch = 200
	}
	for i := 0; i < batch; i++ {
		next := s.Index.Height() + 1
		if next > nodeH {
			return false, nil
		}
		hash, err := s.blockHash(ctx, next)
		if err != nil {
			return false, err
		}
		b, txs, err := FetchBlock(ctx, s.RPC, hash)
		if err != nil {
			return false, err
		}
		if tip, ok := s.Index.Tip(); ok && b.Prev != tip.Hash {
			// the node reorganized between calls: next Step rewinds
			return true, nil
		}
		rec, err := s.Index.Build(b, txs)
		if err != nil {
			return false, err
		}
		if err := s.Index.Append(rec); err != nil {
			return false, err
		}
	}
	return s.Index.Height() < nodeH, nil
}

func (s *Syncer) rewind(ctx context.Context, nodeH int64) error {
	depth := 0
	var from int64 = -1
	for {
		tip, ok := s.Index.Tip()
		if !ok {
			break
		}
		if from < 0 {
			from = tip.Height
		}
		if tip.Height <= nodeH {
			hash, err := s.blockHash(ctx, tip.Height)
			if err != nil && !IsNotFound(err) {
				return err
			}
			if err == nil && hash == tip.Hash {
				break
			}
		}
		if depth >= MaxReorgDepth {
			s.logf("sync: divergence deeper than %d blocks: resetting index", MaxReorgDepth)
			return s.Index.Wipe()
		}
		if _, err := s.Index.Rollback(); err != nil {
			return fmt.Errorf("rollback: %w", err)
		}
		depth++
	}
	if depth > 0 {
		s.mu.Lock()
		s.reorgs++
		s.lastReorg = fmt.Sprintf("%s: rolled back %d block(s) from height %d", time.Now().UTC().Format(time.RFC3339), depth, from)
		s.mu.Unlock()
		s.logf("sync: reorg, rolled back %d block(s) from height %d", depth, from)
	}
	return nil
}

// FetchBlock fetches a block with full transactions (getblock verbosity 2).
func FetchBlock(ctx context.Context, c Caller, hash string) (*RPCBlock, []RPCTx, error) {
	var b RPCBlock
	if err := c.Call(ctx, "getblock", []any{hash, 2}, &b); err != nil {
		return nil, nil, err
	}
	var txs []RPCTx
	if len(b.Tx) > 0 {
		if err := json.Unmarshal(b.Tx, &txs); err != nil {
			return nil, nil, fmt.Errorf("getblock %s: tx: %w", hash, err)
		}
	}
	if b.Hash != hash {
		return nil, nil, errors.New("getblock: hash mismatch")
	}
	return &b, txs, nil
}
