package offlinejournal

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	ErrHeld   = errors.New("本机执行器已暂停写入；请先核对 maintenance status")
	ErrHoldID = errors.New("没有与该编号匹配的维护暂停；请重新核对 maintenance status")
)

const holdFile = ".maintenance.json"

// MaintenanceStatus describes only cooperating router-offline writers. It
// doesn't certify a stopped guest, a usable backup or permission to upgrade.
type MaintenanceStatus struct {
	Scope   string `json:"scope"`
	Runtime string `json:"runtime"`
	Held    bool   `json:"held"`
	HoldID  string `json:"holdId,omitempty"`
}

func maintenanceStatus(id string) MaintenanceStatus {
	return MaintenanceStatus{Scope: "router-offline", Runtime: "not-checked", Held: id != "", HoldID: id}
}

// Caller holds the journal flock. A single JSON string has no duplicate
// keys or omitted zero values to interpret as an implicit release.
func (s *Store) holdID() (string, error) {
	var marker string
	if err := readObject(filepath.Join(s.root, holdFile), &marker); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil // Ledger has never used a hold.
		}
		return "", err
	}
	// A previous writer may have exited after rename and before directory
	// sync. Never accept a visible release until it is durable.
	if err := syncDirectory(s.root); err != nil {
		return "", err
	}
	if marker == "released-v1" {
		return "", nil
	}
	id, ok := strings.CutPrefix(marker, "held-v1:")
	if !ok || !idPattern.MatchString(id) {
		return "", ErrStore
	}
	return id, nil
}

// No new locks here: the caller keeps its original exclusive lock through
// preflight, mutation and commit. An active writer makes Hold return busy.
func (s *Store) allowMutation() error {
	id, err := s.holdID()
	if err != nil {
		return err
	}
	if id != "" {
		return ErrHeld
	}
	return nil
}

// ReadMaintenance never creates a missing journal or lock. A local admin
// can recover the current ID even if the process lost its original output.
func ReadMaintenance(root string) (MaintenanceStatus, error) {
	s, err := openRoot(root, false)
	if err != nil {
		return MaintenanceStatus{}, err
	}
	lock, err := s.acquire(os.O_RDONLY, syscall.LOCK_SH)
	if err != nil {
		return MaintenanceStatus{}, err
	}
	defer lock.Close()
	id, err := s.holdID()
	if err != nil {
		return MaintenanceStatus{}, err
	}
	return maintenanceStatus(id), nil
}

// Hold persists until explicitly released. It neither checks nor changes
// guest state, outstanding operations, or records belonging to any instance.
func Hold(root string) (MaintenanceStatus, error) {
	return changeHold(root, "")
}

// Release only accepts the current generation. The ID is a stale-operation
// guard, not a credential; both commands require local administrator access.
func Release(root, id string) (MaintenanceStatus, error) {
	if !idPattern.MatchString(id) {
		return MaintenanceStatus{}, ErrHoldID
	}
	return changeHold(root, id)
}

func changeHold(root, releaseID string) (MaintenanceStatus, error) {
	create := releaseID == ""
	s, err := openRoot(root, create)
	if err != nil {
		return MaintenanceStatus{}, err
	}
	flags := os.O_RDWR
	if create {
		flags |= os.O_CREATE
	}
	lock, err := s.acquire(flags, syscall.LOCK_EX)
	if err != nil {
		return MaintenanceStatus{}, err
	}
	defer lock.Close()
	current, err := s.holdID()
	if err != nil {
		return MaintenanceStatus{}, err
	}
	id, marker := "", "released-v1"
	if create {
		if current != "" {
			return MaintenanceStatus{}, ErrHeld
		}
		var nonce [16]byte
		rand.Read(nonce[:])
		id = hex.EncodeToString(nonce[:])
		marker = "held-v1:" + id
	} else if current != releaseID {
		return MaintenanceStatus{}, ErrHoldID
	}
	// Keep one atomic state cell. Never replace the flock inode itself.
	if err := s.write(filepath.Join(root, holdFile), marker, false); err != nil {
		return MaintenanceStatus{}, err
	}
	// Do not acknowledge an unreadable or otherwise unusable marker.
	if observed, err := s.holdID(); err != nil || observed != id {
		return MaintenanceStatus{}, ErrStore
	}
	return maintenanceStatus(id), nil
}
