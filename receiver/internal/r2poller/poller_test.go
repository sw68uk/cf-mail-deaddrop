package r2poller

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/pipeline"
)

type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	listCnt atomic.Int64
}

func newFakeS3() *fakeS3 {
	return &fakeS3{objects: make(map[string][]byte)}
}

func (f *fakeS3) ListPrefix(_ context.Context, prefix string) ([]ObjectMeta, error) {
	f.listCnt.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []ObjectMeta
	for k, v := range f.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, ObjectMeta{Key: k, Size: int64(len(v))})
		}
	}
	return out, nil
}

func (f *fakeS3) GetObject(_ context.Context, key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.objects[key]
	if !ok {
		return nil, errors.New("not found")
	}
	return append([]byte(nil), v...), nil
}

func (f *fakeS3) CopyObject(_ context.Context, src, dst string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.objects[src]
	if !ok {
		return errors.New("src not found")
	}
	f.objects[dst] = append([]byte(nil), v...)
	return nil
}

func (f *fakeS3) DeleteObject(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objects, key)
	return nil
}

type fakeProcessor struct {
	fn func(raw []byte) pipeline.Result
}

func (f *fakeProcessor) ProcessEncrypted(_ context.Context, _ string, raw []byte) pipeline.Result {
	return f.fn(raw)
}

func TestR2PollerErrorFlow(t *testing.T) {
	s3 := newFakeS3()
	s3.objects["pending/1-ok.enc"] = []byte("ok")
	s3.objects["pending/2-temp.enc"] = []byte("temp")
	s3.objects["pending/3-perm.enc"] = []byte("perm")

	proc := &fakeProcessor{
		fn: func(raw []byte) pipeline.Result {
			switch string(raw) {
			case "ok":
				return pipeline.Result{ID: "1", Channel: "r2"}
			case "temp":
				return pipeline.Result{ID: "2", Channel: "r2", TempErr: true, Err: errors.New("451")}
			default:
				return pipeline.Result{ID: "3", Channel: "r2", PermErr: true, Err: errors.New("550")}
			}
		},
	}

	p := New(s3, proc, time.Hour)
	count, err := p.SyncOnce(context.Background())
	if err != nil || count != 3 {
		t.Fatalf("SyncOnce = (%d, %v), want (3, nil)", count, err)
	}

	// ok -> deleted
	if _, exists := s3.objects["pending/1-ok.enc"]; exists {
		t.Fatal("ok object should be deleted from pending/")
	}
	// temp -> retained in pending/
	if _, exists := s3.objects["pending/2-temp.enc"]; !exists {
		t.Fatal("temp error object must remain in pending/")
	}
	// perm -> moved to failed/ and deleted from pending/
	if _, exists := s3.objects["pending/3-perm.enc"]; exists {
		t.Fatal("perm error object should be removed from pending/")
	}
	if _, exists := s3.objects["failed/3-perm.enc"]; !exists {
		t.Fatal("perm error object must be copied to failed/")
	}
}

func TestR2PollerDoorbellDebounceCoalescing(t *testing.T) {
	s3 := newFakeS3()
	proc := &fakeProcessor{fn: func(_ []byte) pipeline.Result { return pipeline.Result{} }}
	p := New(s3, proc, time.Hour)
	p.SetDebounceWindow(80 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx)

	// Wait for startup sync
	time.Sleep(40 * time.Millisecond)
	before := s3.listCnt.Load()

	// Fire 10 rapid doorbell triggers
	for i := 0; i < 10; i++ {
		p.TriggerDoorbell()
		time.Sleep(5 * time.Millisecond)
	}
	if p.LastDoorbellAt().IsZero() {
		t.Fatal("expected LastDoorbellAt to be recorded")
	}

	time.Sleep(200 * time.Millisecond)
	after := s3.listCnt.Load()
	delta := after - before
	if delta < 1 || delta > 2 {
		t.Fatalf("expected 1-2 coalesced syncs from 10 rapid doorbells, got %d", delta)
	}
}

func TestR2PollerReplayFailed(t *testing.T) {
	s3 := newFakeS3()
	s3.objects["failed/10-a.enc"] = []byte("a")
	s3.objects["failed/20-b.enc"] = []byte("b")
	s3.objects["failed/ignore.txt"] = []byte("x")

	p := New(s3, &fakeProcessor{fn: func(_ []byte) pipeline.Result { return pipeline.Result{} }}, time.Hour)
	n, err := p.ReplayFailed(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("ReplayFailed = (%d, %v), want (2, nil)", n, err)
	}
	if _, ok := s3.objects["pending/10-a.enc"]; !ok {
		t.Fatal("expected failed/10-a.enc copied to pending/")
	}
	if _, ok := s3.objects["pending/20-b.enc"]; !ok {
		t.Fatal("expected failed/20-b.enc copied to pending/")
	}
	if _, ok := s3.objects["failed/10-a.enc"]; ok {
		t.Fatal("expected failed/10-a.enc removed after replay copy")
	}
	if _, ok := s3.objects["failed/ignore.txt"]; !ok {
		t.Fatal("non-.enc file in failed/ must be left untouched")
	}
}
