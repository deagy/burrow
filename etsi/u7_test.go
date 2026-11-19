package etsi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestKMEErrorBodyContributesNoText is the W5b pin, replacing the U7 behaviour
// that spliced a capped, sanitised slice of the KME error body into the error:
// a hostile body can now contribute nothing at all.
//
// The body here is deliberately 500 bytes of printable text carrying a marker
// that must not appear anywhere in the error. A body that reaches the message
// would put KME-chosen words into a log line, the terminal, and the evidence
// record, which is the finding this closes.
func TestKMEErrorBodyContributesNoText(t *testing.T) {
	const marker = "SYNTHETIC-SECRET-MARKER"
	hostile := marker + " " + strings.Repeat("x", 500-len(marker)-1)
	if len(hostile) != 500 {
		t.Fatalf("test body is %d bytes, want 500", len(hostile))
	}
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, hostile)
	})

	_, _, err := kme.RequestKey(context.Background())
	if err == nil {
		t.Fatal("RequestKey accepted a 500 from the KME")
	}
	msg := err.Error()
	if want := "etsi: request key: qkd: KME 500 Internal Server Error"; msg != want {
		t.Fatalf("err = %q, want exactly %q", msg, want)
	}
	if strings.Contains(msg, marker) {
		t.Errorf("error quotes the kme body: %q", msg)
	}
	if strings.Contains(msg, "xxxx") {
		t.Errorf("error quotes the kme body: %q", msg)
	}
}

// TestKMEErrorBodyJSONFieldsContributeNoText covers the shape a real KME
// actually answers with: a JSON problem document whose free-text fields are
// KME-controlled, so they contribute nothing either. Only the numeric
// diagnostic code is recognized.
func TestKMEErrorBodyJSONFieldsContributeNoText(t *testing.T) {
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"responseCode":403,"responseDescription":"no key for you","diagnostic":"peer unknown"}`)
	})

	_, err := kme.FetchKey(context.Background(), testKeyID)
	if err == nil {
		t.Fatal("FetchKey accepted a 403 from the KME")
	}
	msg := err.Error()
	if want := "etsi: fetch key: qkd: KME 403 Forbidden: response code 403"; msg != want {
		t.Fatalf("err = %q, want %q", msg, want)
	}
}

// TestKMEErrorDiagnosticCodeIsStrict pins what counts as a recognized code: a
// JSON number in the HTTP status range. Anything else — a string, a number out
// of range, a body that does not parse as the recognized shape, or a body over
// the read cap — contributes no text.
func TestKMEErrorDiagnosticCodeIsStrict(t *testing.T) {
	cases := []struct {
		name string
		body string
		code int
		ok   bool
	}{
		{name: "number in range", body: `{"responseCode":404}`, code: 404, ok: true},
		{name: "other fields ignored", body: `{"responseDescription":"boom","responseCode":429,"diagnostic":"x"}`, code: 429, ok: true},
		{name: "no code", body: `{"responseDescription":"boom"}`},
		{name: "code is a string", body: `{"responseCode":"500"}`},
		{name: "code below the status range", body: `{"responseCode":7}`},
		{name: "code above the status range", body: `{"responseCode":999999}`},
		{name: "code is null", body: `{"responseCode":null}`},
		{name: "code is nested", body: `{"diagnostic":{"code":503}}`},
		{name: "not json", body: "kme says no"},
		{name: "empty", body: ""},
		{name: "truncated by the read cap", body: `{"responseCode":503,"padding":"` + strings.Repeat("y", kmeErrorBodyMax) + `"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := kmeDiagnosticCode(strings.NewReader(tc.body))
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v (code %d)", ok, tc.ok, got)
			}
			if ok && got != tc.code {
				t.Errorf("code = %d, want %d", got, tc.code)
			}
		})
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

// TestNonUUIDKeyIDIsNamedAndDoesNotQuote is the W5b half that covers the key
// ID: a KME that answers with a key ID that is not a UUID fails with a named
// protocol error, and the offending value — a KME-controlled string — is not
// quoted back at the caller.
func TestNonUUIDKeyIDIsNamedAndDoesNotQuote(t *testing.T) {
	const hostileID = `../../etc/passwd fake log line`
	for _, op := range []string{"request", "fetch"} {
		t.Run(op, func(t *testing.T) {
			kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, `{"keys":[{"key_ID":"`+hostileID+`","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}`)
			})
			var err error
			if op == "request" {
				_, _, err = kme.RequestKey(context.Background())
			} else {
				_, err = kme.FetchKey(context.Background(), testKeyID)
			}
			if err == nil {
				t.Fatal("a non-uuid key id was accepted")
			}
			if !errors.Is(err, ErrKeyID) {
				t.Errorf("err = %v, want errors.Is(err, etsi.ErrKeyID)", err)
			}
			if strings.Contains(err.Error(), "passwd") || strings.Contains(err.Error(), "fake log line") {
				t.Errorf("error quotes the offending key id: %q", err.Error())
			}
			if strings.ContainsAny(err.Error(), "\n") {
				t.Errorf("error is not one line: %q", err.Error())
			}
		})
	}
}
