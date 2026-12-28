package cfquota

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fakeNotifier struct {
	sent atomic.Int64
}

func (f *fakeNotifier) Notify(_ context.Context, _, _, _ string) (bool, error) {
	f.sent.Add(1)
	return true, nil
}

func TestQuotaClientParsingAlertsAndTokenSafety(t *testing.T) {
	const secretToken = "CF-ANALYTICS-SUPER-SECRET"
	var workersCount atomic.Int64
	workersCount.Store(75_000)

	c := NewClient("acc-123", secretToken)
	c.HTTPClient = &http.Client{
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "Bearer "+secretToken {
				t.Errorf("missing bearer token")
			}
			body := `{
				"data": {
					"viewer": {
						"accounts": [{
							"workersInvocationsAdaptive": [{"sum": {"requests": ` + jsonInt(workersCount.Load()) + `}}],
							"r2StorageAdaptiveGroups": [{"max": {"payloadSize": 1073741824}}],
							"r2OperationsAdaptiveGroups": [
								{"sum": {"requests": 50000}, "dimensions": {"actionType": "PutObject"}},
								{"sum": {"requests": 200000}, "dimensions": {"actionType": "GetObject"}}
							]
						}]
					}
				}
			}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		}),
	}

	n := &fakeNotifier{}
	m := NewMonitor(c, n, time.Hour, 80)
	m.nowFn = func() time.Time { return time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC) }

	// 75% => no alert
	snap, err := m.CheckOnce(context.Background())
	if err != nil {
		t.Fatalf("CheckOnce 75%%: %v", err)
	}
	snapJSON, _ := json.Marshal(snap)
	if strings.Contains(string(snapJSON), secretToken) {
		t.Fatal("UsageSnapshot must NOT leak CF_ANALYTICS_TOKEN")
	}
	if n.sent.Load() != 0 {
		t.Fatalf("expected 0 alerts at 75%%, got %d", n.sent.Load())
	}

	// 85% => fires 1 alert
	workersCount.Store(85_000)
	if _, err := m.CheckOnce(context.Background()); err != nil {
		t.Fatalf("CheckOnce 85%%: %v", err)
	}
	if n.sent.Load() != 1 {
		t.Fatalf("expected 1 alert at 85%%, got %d", n.sent.Load())
	}

	// 88% same period => no duplicate spam
	workersCount.Store(88_000)
	if _, err := m.CheckOnce(context.Background()); err != nil {
		t.Fatalf("CheckOnce 88%%: %v", err)
	}
	if n.sent.Load() != 1 {
		t.Fatalf("expected still 1 alert at 88%% in same period, got %d", n.sent.Load())
	}

	// Unconfigured client degrades gracefully
	unconf := NewMonitor(NewClient("", ""), n, time.Hour, 80)
	snapUnconf, err := unconf.CheckOnce(context.Background())
	if err != nil || snapUnconf.Configured {
		t.Fatalf("expected unconfigured snapshot, got %+v err=%v", snapUnconf, err)
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
