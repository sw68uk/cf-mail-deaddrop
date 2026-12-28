package store

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestStoreCRUDStatsAndCleanup(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	ok, err := s.IsDelivered("m-1")
	if err != nil || ok {
		t.Fatalf("expected not delivered, got ok=%v err=%v", ok, err)
	}

	now := time.Now()
	if err := s.Record(Entry{ID: "m-1", Channel: "r2", Status: StatusDelivered, LatencyMS: 12, CreatedAt: now.UnixMilli()}); err != nil {
		t.Fatalf("Record m-1: %v", err)
	}
	if err := s.Record(Entry{ID: "m-2", Channel: "imap", Status: StatusFailed, LatencyMS: 34, Error: "550 rejected", CreatedAt: now.UnixMilli()}); err != nil {
		t.Fatalf("Record m-2: %v", err)
	}
	if err := s.Record(Entry{ID: "m-old", Channel: "r2", Status: StatusDelivered, LatencyMS: 10, CreatedAt: now.Add(-15 * 24 * time.Hour).UnixMilli()}); err != nil {
		t.Fatalf("Record m-old: %v", err)
	}

	ok, err = s.IsDelivered("m-1")
	if err != nil || !ok {
		t.Fatalf("expected m-1 delivered, got ok=%v err=%v", ok, err)
	}
	ok, err = s.IsDelivered("m-2")
	if err != nil || ok {
		t.Fatalf("expected failed record NOT to count as delivered, got ok=%v err=%v", ok, err)
	}

	stats, err := s.StatsByChannel()
	if err != nil {
		t.Fatalf("StatsByChannel: %v", err)
	}
	if stats["r2"].Delivered != 2 || stats["imap"].Failed != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	removed, err := s.CleanupOlderThan(14, now)
	if err != nil {
		t.Fatalf("CleanupOlderThan: %v", err)
	}
	if removed != 1 {
		t.Fatalf("expected 1 old record removed, got %d", removed)
	}

	recent, err := s.Recent(10)
	if err != nil {
		t.Fatalf("Recent: %v", err)
	}
	if len(recent) != 2 {
		t.Fatalf("expected 2 recent records after cleanup, got %d", len(recent))
	}
}

func TestStoreConcurrency(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				id := fmt.Sprintf("g%d-m%d", gid, i)
				if err := s.Record(Entry{ID: id, Channel: "r2", Status: StatusDelivered, LatencyMS: int64(i)}); err != nil {
					t.Errorf("Record %s: %v", id, err)
				}
				if ok, err := s.IsDelivered(id); err != nil || !ok {
					t.Errorf("IsDelivered %s: ok=%v err=%v", id, ok, err)
				}
			}
		}(g)
	}
	wg.Wait()
}
