package cfquota

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	DefaultEndpoint      = "https://api.cloudflare.com/client/v4/graphql"
	LimitWorkersDaily    = int64(100_000)
	LimitR2StorageBytes  = int64(10 * 1024 * 1024 * 1024) // 10 GiB
	LimitR2ClassAMonthly = int64(1_000_000)
	LimitR2ClassBMonthly = int64(10_000_000)
)

// Metric represents a single usage item with limit and percentage.
type Metric struct {
	Name    string  `json:"name"`
	Used    int64   `json:"used"`
	Limit   int64   `json:"limit"`
	Percent float64 `json:"percent"`
	Period  string  `json:"period"`
}

// UsageSnapshot holds the latest Cloudflare free-tier usage snapshot.
type UsageSnapshot struct {
	Configured bool     `json:"configured"`
	UpdatedAt  string   `json:"updated_at,omitempty"`
	Metrics    []Metric `json:"metrics,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// Client queries the Cloudflare GraphQL Analytics API with a read-only token.
type Client struct {
	AccountID  string
	APIToken   string
	Endpoint   string
	HTTPClient *http.Client
}

// NewClient constructs a Cloudflare Analytics Client.
func NewClient(accountID, apiToken string) *Client {
	return &Client{
		AccountID:  strings.TrimSpace(accountID),
		APIToken:   strings.TrimSpace(apiToken),
		Endpoint:   DefaultEndpoint,
		HTTPClient: &http.Client{Timeout: 12 * time.Second},
	}
}

// Configured reports whether both AccountID and APIToken are present.
func (c *Client) Configured() bool {
	return c != nil && c.AccountID != "" && c.APIToken != ""
}

// Fetch retrieves daily Workers requests and monthly R2 storage / Class A / Class B operations.
func (c *Client) Fetch(ctx context.Context, now time.Time) (UsageSnapshot, error) {
	if !c.Configured() {
		return UsageSnapshot{Configured: false}, nil
	}

	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	monthStart := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	dayKey := dayStart.Format("2006-01-02")
	monthKey := monthStart.Format("2006-01")

	query := `
query ($accountTag: string!, $dayStart: Time!, $monthStart: Time!, $now: Time!) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      workersInvocationsAdaptive(limit: 1000, filter: { datetime_geq: $dayStart, datetime_leq: $now }) {
        sum { requests }
      }
      r2StorageAdaptiveGroups(limit: 100, filter: { datetime_geq: $monthStart, datetime_leq: $now }) {
        max { payloadSize }
      }
      r2OperationsAdaptiveGroups(limit: 1000, filter: { datetime_geq: $monthStart, datetime_leq: $now }) {
        sum { requests }
        dimensions { actionType }
      }
    }
  }
}`
	reqBody, err := json.Marshal(map[string]any{
		"query": query,
		"variables": map[string]any{
			"accountTag": c.AccountID,
			"dayStart":   dayStart.Format(time.RFC3339),
			"monthStart": monthStart.Format(time.RFC3339),
			"now":        now.UTC().Format(time.RFC3339),
		},
	})
	if err != nil {
		return UsageSnapshot{Configured: true, Error: err.Error()}, err
	}

	endpoint := c.Endpoint
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return UsageSnapshot{Configured: true, Error: err.Error()}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIToken)
	req.Header.Set("Content-Type", "application/json")

	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 12 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return UsageSnapshot{Configured: true, Error: err.Error()}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		err := fmt.Errorf("cloudflare graphql returned HTTP %d", resp.StatusCode)
		return UsageSnapshot{Configured: true, Error: err.Error()}, err
	}

	var gqlResp struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Data struct {
			Viewer struct {
				Accounts []struct {
					Workers []struct {
						Sum struct {
							Requests int64 `json:"requests"`
						} `json:"sum"`
					} `json:"workersInvocationsAdaptive"`
					R2Storage []struct {
						Max struct {
							PayloadSize int64 `json:"payloadSize"`
						} `json:"max"`
					} `json:"r2StorageAdaptiveGroups"`
					R2Ops []struct {
						Sum struct {
							Requests int64 `json:"requests"`
						} `json:"sum"`
						Dimensions struct {
							ActionType string `json:"actionType"`
						} `json:"dimensions"`
					} `json:"r2OperationsAdaptiveGroups"`
				} `json:"accounts"`
			} `json:"viewer"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&gqlResp); err != nil {
		return UsageSnapshot{Configured: true, Error: err.Error()}, err
	}
	if len(gqlResp.Errors) > 0 {
		err := fmt.Errorf("cloudflare graphql error: %s", gqlResp.Errors[0].Message)
		return UsageSnapshot{Configured: true, Error: err.Error()}, err
	}
	if len(gqlResp.Data.Viewer.Accounts) == 0 {
		err := fmt.Errorf("cloudflare graphql returned no account data")
		return UsageSnapshot{Configured: true, Error: err.Error()}, err
	}

	acct := gqlResp.Data.Viewer.Accounts[0]
	var workersReq, r2Storage, classA, classB int64
	for _, w := range acct.Workers {
		workersReq += w.Sum.Requests
	}
	for _, s := range acct.R2Storage {
		if s.Max.PayloadSize > r2Storage {
			r2Storage = s.Max.PayloadSize
		}
	}
	for _, op := range acct.R2Ops {
		if isClassAAction(op.Dimensions.ActionType) {
			classA += op.Sum.Requests
		} else {
			classB += op.Sum.Requests
		}
	}

	snap := UsageSnapshot{
		Configured: true,
		UpdatedAt:  now.UTC().Format(time.RFC3339),
		Metrics: []Metric{
			newMetric("workers_requests_daily", workersReq, LimitWorkersDaily, dayKey),
			newMetric("r2_storage_bytes", r2Storage, LimitR2StorageBytes, monthKey),
			newMetric("r2_class_a_ops_monthly", classA, LimitR2ClassAMonthly, monthKey),
			newMetric("r2_class_b_ops_monthly", classB, LimitR2ClassBMonthly, monthKey),
		},
	}
	return snap, nil
}

func newMetric(name string, used, limit int64, period string) Metric {
	var pct float64
	if limit > 0 {
		pct = float64(used) * 100.0 / float64(limit)
	}
	return Metric{
		Name:    name,
		Used:    used,
		Limit:   limit,
		Percent: pct,
		Period:  period,
	}
}

func isClassAAction(action string) bool {
	switch action {
	case "ListBuckets", "PutBucket", "ListObjects", "PutObject", "CopyObject",
		"CompleteMultipartUpload", "CreateMultipartUpload", "ListMultipartUploads",
		"UploadPart", "UploadPartCopy", "ListParts", "PutBucketEncryption",
		"PutBucketCors", "PutBucketLifecycleConfiguration":
		return true
	default:
		return false
	}
}
