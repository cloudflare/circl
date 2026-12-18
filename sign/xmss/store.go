package xmss

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// Store is the durability boundary for XMSS's stateful one-time-key index.
//
// XMSS security collapses if any leaf index is ever used for two different
// signatures. The in-memory index on a PrivateKey is not enough: a process can
// crash (or be replicated) between producing a signature and persisting the
// advanced index, after which the old index is handed out again. A Store makes
// the index the authority and persists it BEFORE a signature exists.
//
// Contract: ReserveNext must atomically and DURABLY record that an index has
// been consumed, then return it. When it returns idx, idx must already be on
// stable storage, so that after any crash the next ReserveNext returns a
// strictly greater value. An implementation that cannot guarantee this (e.g.
// MemoryStore) is suitable only for tests or single-shot ephemeral keys.
type Store interface {
	// ReserveNext durably consumes and returns the next unused leaf index.
	ReserveNext() (uint64, error)
}

// ErrStoreExhausted is returned by a Store that has handed out every index up
// to the limit it was created with.
var ErrStoreExhausted = errors.New("xmss: store index space exhausted")

// MemoryStore is a non-durable Store for tests and ephemeral keys. It is
// goroutine-safe but does NOT survive a crash — do not use it to protect a
// long-lived key.
type MemoryStore struct {
	mu    sync.Mutex
	next  uint64
	limit uint64
}

// NewMemoryStore returns a MemoryStore handing out indices in [start, limit).
func NewMemoryStore(start, limit uint64) *MemoryStore {
	return &MemoryStore{next: start, limit: limit}
}

// ReserveNext implements Store.
func (m *MemoryStore) ReserveNext() (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.next >= m.limit {
		return 0, ErrStoreExhausted
	}
	idx := m.next
	m.next++
	return idx, nil
}

// FileStore is a crash-safe Store that persists the next index to a file using
// a write-temp + fsync + atomic-rename sequence, so the advanced index is on
// stable storage before ReserveNext returns. It is goroutine-safe within one
// process; callers must not point two processes at the same path concurrently.
type FileStore struct {
	mu    sync.Mutex
	path  string
	next  uint64
	limit uint64
}

// OpenFileStore opens or creates a FileStore at path. If the file exists its
// stored index is loaded; otherwise the store starts at 0. limit is the
// exclusive upper bound (typically 1<<height for the key's parameter set).
func OpenFileStore(path string, limit uint64) (*FileStore, error) {
	fs := &FileStore{path: path, limit: limit}
	data, err := os.ReadFile(path) //nolint:gosec // G304: the state-file path is caller-supplied by design
	switch {
	case err == nil:
		v, perr := strconv.ParseUint(string(trimSpace(data)), 10, 64)
		if perr != nil {
			return nil, perr
		}
		fs.next = v
	case os.IsNotExist(err):
		fs.next = 0
	default:
		return nil, err
	}
	return fs, nil
}

// ReserveNext implements Store with durable, atomic persistence.
func (f *FileStore) ReserveNext() (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.next >= f.limit {
		return 0, ErrStoreExhausted
	}
	idx := f.next
	// Persist idx+1 BEFORE returning idx, so a crash can only ever skip
	// indices forward, never hand the same one out twice.
	if err := f.persist(f.next + 1); err != nil {
		return 0, err
	}
	f.next++
	return idx, nil
}

// persist atomically writes v to the store file: write a temp file in the same
// directory, fsync it, then rename over the target (and fsync the directory).
func (f *FileStore) persist(v uint64) error {
	dir := filepath.Dir(f.path)
	tmp, err := os.CreateTemp(dir, ".xmss-store-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op if the rename succeeded
	if _, err = tmp.WriteString(strconv.FormatUint(v, 10)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, f.path); err != nil {
		return err
	}
	// fsync the directory so the rename itself is durable.
	if d, derr := os.Open(dir); derr == nil { //nolint:gosec // G304: dir derived from the caller-supplied store path
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// trimSpace trims trailing whitespace/newlines without importing strings.
func trimSpace(b []byte) []byte {
	i := len(b)
	for i > 0 {
		c := b[i-1]
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			i--
			continue
		}
		break
	}
	return b[:i]
}
