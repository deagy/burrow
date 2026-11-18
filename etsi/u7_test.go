package etsi

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestKMEErrorBodyCappedAndSanitized is the U7 etsi bullet: a non-200 KME
// response contributes its own explanation to the returned error — capped,
// and collapsed to a single sanitized line so a hostile body can neither
// inflate the error without bound nor forge extra log lines.
func TestKMEErrorBodyCappedAndSanitized(t *testing.T) {
	hostile := "kme says\nno\tkey\x00 for\x1b[31m you\x1b[0m " + strings.Repeat("x", 600)
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, hostile)
	})

	_, _, err := kme.RequestKey(context.Background())
	if err == nil {
		t.Fatal("RequestKey accepted a 500 from the KME")
	}
	msg := err.Error()
	const prefix = "etsi: request key: qkd: KME 500 Internal Server Error: "
	if !strings.HasPrefix(msg, prefix) {
		t.Fatalf("err = %q, want prefix %q", msg, prefix)
	}
	if strings.ContainsAny(msg, "\n\r\t\x00\x1b") {
		t.Errorf("error must be a single sanitized line: %q", msg)
	}
	detail := strings.TrimPrefix(msg, prefix)
	if !strings.HasPrefix(detail, "kme says no key for") {
		t.Errorf("sanitized body = %q, want the collapsed hostile text", detail)
	}
	if len(detail) > kmeErrorBodyMax {
		t.Errorf("error body is %d bytes, over the %d-byte cap", len(detail), kmeErrorBodyMax)
	}
}

// TestKMEEmptyErrorBodyStopsAtStatus pins the no-body shape: nothing is
// invented when the KME says nothing.
func TestKMEEmptyErrorBodyStopsAtStatus(t *testing.T) {
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	_, err := kme.FetchKey(context.Background(), testKeyID)
	if err == nil {
		t.Fatal("FetchKey accepted a 503 from the KME")
	}
	if want := "etsi: fetch key: qkd: KME 503 Service Unavailable"; err.Error() != want {
		t.Errorf("err = %q, want %q", err, want)
	}
}
