package server

import (
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/sw68uk/cf-mail-deaddrop/receiver/internal/authstore"
)

// DoorbellTrigger is implemented by r2poller.Poller.
type DoorbellTrigger interface {
	TriggerDoorbell()
}

// NewDoorbellHandler returns the strictly isolated HTTP handler for DOORBELL_ADDR.
// It exposes ONLY POST <doorbellPath>; all other routes return 404 and other methods return 405.
func NewDoorbellHandler(doorbellPath string, auth *authstore.AuthStore, trigger DoorbellTrigger) http.Handler {
	path := strings.TrimSpace(doorbellPath)
	if path == "" {
		path = "/hook/wake"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != path {
			log.Printf("doorbell: rejected path=%s method=%s remote=%s (404)", r.URL.Path, r.Method, r.RemoteAddr)
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			log.Printf("doorbell: rejected method=%s remote=%s (405)", r.Method, r.RemoteAddr)
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Reject any non-empty request body (explicit Content-Length or chunked).
		if r.ContentLength > 0 {
			log.Printf("doorbell: rejected non-empty body (content-length=%d) remote=%s (413)", r.ContentLength, r.RemoteAddr)
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		if r.Body != nil {
			var probe [1]byte
			n, _ := io.ReadFull(io.LimitReader(r.Body, 1), probe[:])
			if n > 0 {
				log.Printf("doorbell: rejected non-empty chunked body remote=%s (413)", r.RemoteAddr)
				http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
				return
			}
		}

		secret := r.Header.Get("X-Wake-Secret")
		if !auth.VerifyWakeSecret(secret) {
			log.Printf("doorbell: rejected invalid X-Wake-Secret remote=%s (403)", r.RemoteAddr)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		log.Printf("doorbell: accepted wake signal remote=%s (202)", r.RemoteAddr)
		if trigger != nil {
			trigger.TriggerDoorbell()
		}
		w.WriteHeader(http.StatusAccepted)
	})
}
