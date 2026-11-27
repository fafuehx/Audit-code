package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/fafuehx/audit-code/internal/model"
)

const maxPersistedScans = 100

type scanEntry struct {
	report *model.ScanReport
	cancel context.CancelFunc
	subs   map[chan model.ProgressEvent]struct{}
	lastEv *model.ProgressEvent
}

// ScanStore manages active and completed scans safely across goroutines,
// optionally persisting completed (redacted) scan reports to disk so history
// survives application restarts.
type ScanStore struct {
	mu          sync.RWMutex
	persistMu   sync.Mutex
	persistPath string
	entries     map[string]*scanEntry
}

// DefaultHistoryPath returns the OS-standard per-user path for persisted scan history
// (e.g., %APPDATA%\AuditCode\history.json on Windows).
func DefaultHistoryPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "AuditCode", "history.json")
}

// DefaultKeyPath returns the OS-standard per-user path for the local HMAC fingerprint key.
func DefaultKeyPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "AuditCode", "fingerprint.key")
}

// NewScanStore initializes an empty in-memory ScanStore (ideal for isolated unit tests).
func NewScanStore() *ScanStore {
	return &ScanStore{
		entries: make(map[string]*scanEntry),
	}
}

// NewPersistentScanStore loads previously saved scan reports from filePath and
// automatically persists future completed scans and deletions atomically.
func NewPersistentScanStore(filePath string) *ScanStore {
	s := &ScanStore{
		persistPath: filePath,
		entries:     make(map[string]*scanEntry),
	}
	if filePath != "" {
		s.loadFromDisk()
	}
	return s
}

func (s *ScanStore) loadFromDisk() {
	data, err := os.ReadFile(s.persistPath)
	if err != nil || len(data) == 0 {
		return
	}
	var reports []*model.ScanReport
	if err := json.Unmarshal(data, &reports); err != nil {
		return
	}
	s.mu.Lock()
	for _, rep := range reports {
		if rep == nil || rep.ID == "" {
			continue
		}
		if rep.Status == model.StatusRunning || rep.Status == model.StatusQueued {
			rep.Status = model.StatusCancelled
			if rep.Error == "" {
				rep.Error = "interrupted when application closed"
			}
		}
		if rep.Findings == nil {
			rep.Findings = []model.Finding{}
		}
		s.entries[rep.ID] = &scanEntry{
			report: rep,
			subs:   make(map[chan model.ProgressEvent]struct{}),
		}
	}
	s.mu.Unlock()
}

func (s *ScanStore) saveToDisk() {
	if s.persistPath == "" {
		return
	}

	s.mu.RLock()
	reports := make([]*model.ScanReport, 0, len(s.entries))
	for _, entry := range s.entries {
		if entry.report == nil {
			continue
		}
		// Only persist terminal scans; running scans are persisted once they finish.
		if entry.report.Status == model.StatusRunning || entry.report.Status == model.StatusQueued {
			continue
		}
		cp := *entry.report
		reports = append(reports, &cp)
	}
	s.mu.RUnlock()

	sort.Slice(reports, func(i, j int) bool {
		return reports[i].StartedAt.After(reports[j].StartedAt)
	})
	if len(reports) > maxPersistedScans {
		reports = reports[:maxPersistedScans]
	}

	payload, err := json.MarshalIndent(reports, "", "  ")
	if err != nil {
		return
	}

	s.persistMu.Lock()
	defer s.persistMu.Unlock()

	dir := filepath.Dir(s.persistPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmpPath := s.persistPath + ".tmp"
	if err := os.WriteFile(tmpPath, payload, 0o600); err != nil {
		return
	}
	// On Windows os.Rename replaces existing files atomically via MoveFileExW.
	if err := os.Rename(tmpPath, s.persistPath); err != nil {
		_ = os.Remove(s.persistPath)
		_ = os.Rename(tmpPath, s.persistPath)
	}
}

// Create registers a new scan job and its cancellation handle.
func (s *ScanStore) Create(report *model.ScanReport, cancel context.CancelFunc) {
	s.mu.Lock()
	s.entries[report.ID] = &scanEntry{
		report: report,
		cancel: cancel,
		subs:   make(map[chan model.ProgressEvent]struct{}),
	}
	isTerminal := report.Status != model.StatusRunning && report.Status != model.StatusQueued
	s.mu.Unlock()

	if isTerminal {
		s.saveToDisk()
	}
}

// Update replaces the stored report for an existing scan and persists terminal states.
func (s *ScanStore) Update(report *model.ScanReport) {
	s.mu.Lock()
	isTerminal := false
	if entry, ok := s.entries[report.ID]; ok {
		entry.report = report
		if report.Status != model.StatusRunning && report.Status != model.StatusQueued {
			entry.cancel = nil
			isTerminal = true
		}
	}
	s.mu.Unlock()

	if isTerminal {
		s.saveToDisk()
	}
}

// Publish sends a progress snapshot to all active SSE subscribers without blocking.
func (s *ScanStore) Publish(ev model.ProgressEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[ev.ScanID]
	if !ok {
		return
	}
	cp := ev
	entry.lastEv = &cp
	for ch := range entry.subs {
		select {
		case ch <- ev:
		default:
			// Drop intermediate tick if subscriber is slow; latest event wins on next tick.
		}
	}
}

// Subscribe registers an SSE subscriber channel for scanID and returns an unsubscribe function.
func (s *ScanStore) Subscribe(scanID string) (<-chan model.ProgressEvent, *model.ProgressEvent, *model.ScanReport, func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[scanID]
	if !ok {
		return nil, nil, nil, nil, false
	}
	ch := make(chan model.ProgressEvent, 16)
	entry.subs[ch] = struct{}{}
	unsub := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if e, exists := s.entries[scanID]; exists {
			delete(e.subs, ch)
		}
		close(ch)
	}
	return ch, entry.lastEv, entry.report, unsub, true
}

// Get retrieves a scan report by ID.
func (s *ScanStore) Get(scanID string) (*model.ScanReport, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.entries[scanID]
	if !ok {
		return nil, false
	}
	return entry.report, true
}

// ListSummaries returns lightweight copies of all scans sorted newest first.
func (s *ScanStore) ListSummaries() []model.ScanReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.ScanReport, 0, len(s.entries))
	for _, entry := range s.entries {
		r := *entry.report
		r.Findings = nil // Omit full findings array in list view
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

// CancelOrDelete cancels a running scan or deletes a finished scan from memory and disk.
func (s *ScanStore) CancelOrDelete(scanID string) (cancelled bool, existed bool) {
	s.mu.Lock()
	entry, ok := s.entries[scanID]
	if !ok {
		s.mu.Unlock()
		return false, false
	}
	if entry.cancel != nil && (entry.report.Status == model.StatusRunning || entry.report.Status == model.StatusQueued) {
		entry.cancel()
		s.mu.Unlock()
		return true, true
	}
	delete(s.entries, scanID)
	s.mu.Unlock()

	s.saveToDisk()
	return false, true
}

// ClearCompleted removes all non-running scans from memory and updates the persisted history file.
func (s *ScanStore) ClearCompleted() int {
	s.mu.Lock()
	removed := 0
	for id, entry := range s.entries {
		if entry.report.Status == model.StatusRunning || entry.report.Status == model.StatusQueued {
			continue
		}
		delete(s.entries, id)
		removed++
	}
	s.mu.Unlock()

	if removed > 0 {
		s.saveToDisk()
	}
	return removed
}
