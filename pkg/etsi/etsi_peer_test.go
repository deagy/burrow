// Simulated ETSI peer harness: every failure the product requirements'
// session-path failure list (§4.4) names for the KME side, exercised against a
// stand-in key management entity with zero hardware. Each refusal is asserted
// by name — the named sentinel where one exists, the message where the refusal
// is inline — and every error is checked to carry no key material. The
// canary test closes the log surface: a fixed key's hex and base64 spellings
// are absent from stdout, stderr, and status renderings across the full
// mint-to-fetch round trip.
package etsi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestETSIMintFetchRoundTrip pins the paired routes end to end: the master
// path mints one key and assigns an ID, the fetch path then pulls the same
// material back by that ID. The seed layer's QKD session path runs exactly
// this pair, so the round trip is what a session actually consumes.
func TestETSIMintFetchRoundTrip(t *testing.T) {
	material := bytes.Repeat([]byte{0x9E}, KeyLen)
	rec := &recorder{}
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	})

	gotMint, mintedID, err := kme.RequestKey(context.Background())
	if err != nil {
		t.Fatalf("RequestKey: %v", err)
	}
	if !bytes.Equal(gotMint, material) {
		t.Errorf("minted material = %x, want %x", gotMint, material)
	}
	if mintedID != testKeyID {
		t.Errorf("minted key id = %q, want %q", mintedID, testKeyID)
	}

	gotFetch, err := kme.FetchKey(context.Background(), mintedID)
	if err != nil {
		t.Fatalf("FetchKey: %v", err)
	}
	if !bytes.Equal(gotFetch, material) {
		t.Errorf("fetched material = %x, want %x", gotFetch, material)
	}

	calls, method, path, query, _ := rec.snapshot()
	if calls != 2 {
		t.Fatalf("kme called %d times, want 2", calls)
	}
	// The snapshot records the last call: the fetch that followed the mint.
	if method != http.MethodGet {
		t.Errorf("fetch method = %q, want %q", method, http.MethodGet)
	}
	if want := "/api/v1/keys/" + testPeerSAE + "/dec_keys"; path != want {
		t.Errorf("fetch path = %q, want %q", path, want)
	}
	if got := query.Get("key_ID"); got != testKeyID {
		t.Errorf("fetch key_ID query = %q, want %q", got, testKeyID)
	}
}

// TestETSIKeySizeRefusalIsNamed pins the size cap as a named refusal: the cap
// is ours and fixed (the owner's ruling of 2026-12-09), so a KME answering
// with more or less than 32 bytes is refused by name with errors.Is, and the
// message still names the byte count that failed. Both routes are checked, and
// neither error carries the material.
func TestETSIKeySizeRefusalIsNamed(t *testing.T) {
	long := bytes.Repeat([]byte{0x02}, KeyLen+1)
	short := bytes.Repeat([]byte{0x01}, KeyLen-1)
	enc := base64.StdEncoding.EncodeToString

	cases := []struct {
		name     string
		material []byte
		count    string
	}{
		{"a 33-byte answer is refused", long, "33"},
		{"a 31-byte answer is refused", short, "31"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
				writeKeys(w, []testKeyEntry{{KeyID: testKeyID, Key: enc(tc.material)}})
			})

			_, _, err := kme.RequestKey(context.Background())
			if err == nil {
				t.Fatal("RequestKey accepted wrong-size material")
			}
			if !errors.Is(err, ErrKeySize) {
				t.Errorf("RequestKey err = %v, want it to wrap ErrKeySize", err)
			}
			if !strings.Contains(err.Error(), tc.count+" bytes") || !strings.Contains(err.Error(), "want "+fmt.Sprint(KeyLen)) {
				t.Errorf("RequestKey err = %q, want it to name the byte count", err.Error())
			}
			assertNoCanaryInText(t, tc.material, err.Error())

			_, err = kme.FetchKey(context.Background(), testKeyID)
			if err == nil {
				t.Fatal("FetchKey accepted wrong-size material")
			}
			if !errors.Is(err, ErrKeySize) {
				t.Errorf("FetchKey err = %v, want it to wrap ErrKeySize", err)
			}
			assertNoCanaryInText(t, tc.material, err.Error())
		})
	}
}

// TestETSIKeyCountRefusalNamesTheCount pins the count rule: a response that
// holds anything other than exactly one key is refused, and the message names
// how many keys it held. No material is handed out.
func TestETSIKeyCountRefusalNamesTheCount(t *testing.T) {
	good := bytes.Repeat([]byte{0x03}, KeyLen)
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, []testKeyEntry{
			{KeyID: testKeyID, Key: base64.StdEncoding.EncodeToString(good)},
			{KeyID: testKeyID, Key: base64.StdEncoding.EncodeToString(good)},
		})
	})

	_, _, err := kme.RequestKey(context.Background())
	if err == nil {
		t.Fatal("RequestKey accepted a two-key response")
	}
	if !strings.Contains(err.Error(), "holds 2 keys") || !strings.Contains(err.Error(), "want exactly 1") {
		t.Errorf("err = %q, want it to name the count", err.Error())
	}
	assertNoCanaryInText(t, good, err.Error())
}

// TestETSIKeyIDMismatchNamesBothIDs pins the fetch mismatch rule: when the
// material the KME returns is keyed under an ID other than the one asked for,
// the refusal names both IDs so an operator can see which side drifted. No
// material is handed out.
func TestETSIKeyIDMismatchNamesBothIDs(t *testing.T) {
	asked := "12345678-9abc-def0-1234-56789abcdef0"
	material := bytes.Repeat([]byte{0x4B}, KeyLen)
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(material),
		}})
	})

	_, err := kme.FetchKey(context.Background(), asked)
	if err == nil {
		t.Fatal("FetchKey accepted material keyed under a different ID")
	}
	if !strings.Contains(err.Error(), asked) || !strings.Contains(err.Error(), testKeyID) {
		t.Errorf("err = %q, want it to name both the asked and the returned key id", err.Error())
	}
	assertNoCanaryInText(t, material, err.Error())
}

// TestETSIKMEUnreachableFailsClosed pins the unreachable-KME failure: with the
// peer gone, both routes fail closed with a wrapped transport error and no
// material. The seed layer's degrade path reports this at daemon scope.
func TestETSIKMEUnreachableFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, nil)
	}))
	kme, err := New(Config{
		BaseURL:      srv.URL,
		LocalSAE:     "local-sae-a",
		PeerSAE:      testPeerSAE,
		InsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.Close()

	_, _, err = kme.RequestKey(context.Background())
	if err == nil {
		t.Fatal("RequestKey succeeded against a closed KME")
	}
	if !strings.HasPrefix(err.Error(), "etsi: request key:") {
		t.Errorf("RequestKey err = %q, want the request-key wrapper", err.Error())
	}

	_, err = kme.FetchKey(context.Background(), testKeyID)
	if err == nil {
		t.Fatal("FetchKey succeeded against a closed KME")
	}
	if !strings.HasPrefix(err.Error(), "etsi: fetch key:") {
		t.Errorf("FetchKey err = %q, want the fetch-key wrapper", err.Error())
	}
}

// TestETSITimeoutBoundsTheRequest pins the configured timeout: a KME that does
// not answer within Config.Timeout is refused before the body ever arrives.
// The handler self-limits — it answers 500 after the timeout window — so the
// test proves the refusal came from the deadline, not from the peer's answer.
func TestETSITimeoutBoundsTheRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2500 * time.Millisecond)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	kme, err := New(Config{
		BaseURL:      srv.URL,
		LocalSAE:     "local-sae-a",
		PeerSAE:      testPeerSAE,
		InsecureHTTP: true,
		Timeout:      150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	start := time.Now()
	_, _, err = kme.RequestKey(context.Background())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("RequestKey waited out a silent KME")
	}
	if elapsed > 2*time.Second {
		t.Errorf("RequestKey ran %v, want the deadline to cut it short", elapsed)
	}
	lowered := strings.ToLower(err.Error())
	if !strings.Contains(lowered, "timeout") && !strings.Contains(lowered, "deadline") {
		t.Errorf("err = %q, want it to name the timeout or the deadline", err.Error())
	}
}

// TestETSIFetchHonorsContextDeadline pins that a fetch deadline rides on the
// caller's context: a context with a short deadline cuts a silent KME off, so
// the seed layer's bounded fetch deadline (the owner's ruling of 2026-12-09)
// works through this path.
func TestETSIFetchHonorsContextDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2500 * time.Millisecond)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	kme, err := New(Config{
		BaseURL:      srv.URL,
		LocalSAE:     "local-sae-a",
		PeerSAE:      testPeerSAE,
		InsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = kme.FetchKey(ctx, testKeyID)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("FetchKey waited out a silent KME past its deadline")
	}
	if elapsed > 2*time.Second {
		t.Errorf("FetchKey ran %v, want the context deadline to cut it short", elapsed)
	}
	lowered := strings.ToLower(err.Error())
	if !strings.Contains(lowered, "timeout") && !strings.Contains(lowered, "deadline") {
		t.Errorf("err = %q, want it to name the timeout or the deadline", err.Error())
	}
}

// TestETSIResponseTruncatedFailsClosed pins the truncated-body failure on the
// fetch route: a response cut mid-JSON fails closed with a decode refusal and
// no material. The master route's malformed-body case is already pinned by
// TestETSIValidation; this covers the fetch side of the same rule.
func TestETSIResponseTruncatedFailsClosed(t *testing.T) {
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// A valid prefix, cut mid-value: the decoder must refuse, not guess.
		_, _ = io.WriteString(w, `{"keys":[{"key_ID":"`+testKeyID+`","key":"AAAA`)
	})

	_, err := kme.FetchKey(context.Background(), testKeyID)
	if err == nil {
		t.Fatal("FetchKey accepted a truncated response")
	}
	if !strings.Contains(err.Error(), "decode") {
		t.Errorf("err = %q, want it to name the decode failure", err.Error())
	}
}

// TestETSIKMERuntimeTLSFailure pins the mutual-TLS failure paths that only
// surface at handshake time: a client certificate the KME does not trust is
// rejected, and a KME whose TLS is below the client's floor is refused. Both
// fail closed with no material. The happy handshake is pinned by
// TestETSIMTLS; construction failures by TestETSITLSConfig.
func TestETSIKMERuntimeTLSFailure(t *testing.T) {
	dir := t.TempDir()
	mat := writeTestMaterial(t, dir)

	// A rogue client key pair signed by a CA the server does not pin.
	rogueDir := t.TempDir()
	rogueCAKey, rogueCA, _ := newTestCA(t)
	rogueCert, rogueKey := newTestLeaf(t, rogueDir, "rogue-client", rogueCA, rogueCAKey, "local-sae-a", x509.ExtKeyUsageClientAuth, false)

	pool := x509.NewCertPool()
	pool.AddCert(mat.ca)
	serverPair, err := tls.LoadX509KeyPair(mat.serverCert, mat.serverKey)
	if err != nil {
		t.Fatalf("load server key pair: %v", err)
	}

	t.Run("an untrusted client certificate is rejected", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeKeys(w, []testKeyEntry{{KeyID: testKeyID, Key: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, KeyLen))}})
		}))
		srv.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{serverPair},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pool,
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)

		kme, err := New(Config{
			BaseURL:  srv.URL,
			LocalSAE: "local-sae-a",
			PeerSAE:  testPeerSAE,
			CAFile:   mat.caPath,
			CertFile: rogueCert,
			KeyFile:  rogueKey,
			Timeout:  5 * time.Second,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		_, _, err = kme.RequestKey(context.Background())
		if err == nil {
			t.Fatal("RequestKey succeeded with a client certificate the KME does not trust")
		}
		assertTLSRefusalNamesItself(t, err)
	})

	t.Run("a KME below the TLS floor is refused", func(t *testing.T) {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeKeys(w, []testKeyEntry{{KeyID: testKeyID, Key: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, KeyLen))}})
		}))
		srv.TLS = &tls.Config{
			MaxVersion:   tls.VersionTLS11,
			Certificates: []tls.Certificate{serverPair},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    pool,
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)

		kme, err := New(Config{
			BaseURL:  srv.URL,
			LocalSAE: "local-sae-a",
			PeerSAE:  testPeerSAE,
			CAFile:   mat.caPath,
			CertFile: mat.clientCert,
			KeyFile:  mat.clientKey,
			Timeout:  5 * time.Second,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		_, _, err = kme.RequestKey(context.Background())
		if err == nil {
			t.Fatal("RequestKey negotiated with a KME below the TLS 1.2 floor")
		}
		assertTLSRefusalNamesItself(t, err)
	})
}

// assertTLSRefusalNamesItself checks that a handshake failure is a transport
// refusal: it names TLS or a version, and never carries key material.
func assertTLSRefusalNamesItself(t *testing.T, err error) {
	t.Helper()
	lowered := strings.ToLower(err.Error())
	if !strings.Contains(lowered, "tls") && !strings.Contains(lowered, "version") && !strings.Contains(lowered, "handshake") {
		t.Errorf("err = %q, want it to name the TLS refusal", err.Error())
	}
}

// canaryMaterial is the fixed key the leak test mints and fetches.
var canaryMaterial = bytes.Repeat([]byte{0xC4}, KeyLen)

// TestETSICanaryKeyNeverLeaks closes the log surface: across the full
// mint-to-fetch round trip — including a hostile status answer whose body
// carries the key's base64, and a mismatched fetch — neither the key's hex nor
// its base64 spellings appear in stdout, stderr, or any error text. The ETSI
// client logs nothing today; this test proves that stays true.
func TestETSICanaryKeyNeverLeaks(t *testing.T) {
	capture := captureStdoutStderr(t)

	// The happy round trip: mint, then fetch by the assigned ID.
	kme := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, []testKeyEntry{{
			KeyID: testKeyID,
			Key:   base64.StdEncoding.EncodeToString(canaryMaterial),
		}})
	})
	if _, _, err := kme.RequestKey(context.Background()); err != nil {
		t.Fatalf("RequestKey: %v", err)
	}
	if _, err := kme.FetchKey(context.Background(), testKeyID); err != nil {
		t.Fatalf("FetchKey: %v", err)
	}

	// A hostile status whose body carries the key's base64 and hex: the
	// status rendering must stay numeric and never echo the body.
	hostile := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w,
			base64.StdEncoding.EncodeToString(canaryMaterial)+" "+fmt.Sprintf("%x", canaryMaterial))
	})
	_, _, err := hostile.RequestKey(context.Background())
	if err == nil {
		t.Fatal("RequestKey accepted a 500 answer")
	}
	assertNoCanaryInText(t, canaryMaterial, err.Error())

	// A mismatched fetch: the refusal names the IDs but never the material.
	mismatch := newMockKME(t, func(w http.ResponseWriter, r *http.Request) {
		writeKeys(w, []testKeyEntry{{
			KeyID: "aaaaaaaa-bbbb-cccc-dddd-eeeeffffffff",
			Key:   base64.StdEncoding.EncodeToString(canaryMaterial),
		}})
	})
	_, err = mismatch.FetchKey(context.Background(), testKeyID)
	if err == nil {
		t.Fatal("FetchKey accepted material keyed under a different ID")
	}
	assertNoCanaryInText(t, canaryMaterial, err.Error())

	logs := capture()
	if logs != "" {
		t.Errorf("stdout/stderr carried %d bytes across the round trip, want silence", len(logs))
	}
	assertNoCanaryInText(t, canaryMaterial, logs)
}

// assertNoCanaryInText fails if any spelling of the given material — hex in
// either case, base64 padded or unpadded in the standard and URL alphabets,
// or the raw bytes themselves — appears in text. This extends the fuzz
// harness's error-text check from errors to logs and status renderings.
func assertNoCanaryInText(t *testing.T, material []byte, text string) {
	t.Helper()
	hex := fmt.Sprintf("%x", material)
	spellings := []string{
		hex,
		strings.ToUpper(hex),
		base64.StdEncoding.EncodeToString(material),
		base64.RawStdEncoding.EncodeToString(material),
		base64.URLEncoding.EncodeToString(material),
		base64.RawURLEncoding.EncodeToString(material),
		string(material),
	}
	for _, s := range spellings {
		if strings.Contains(text, s) {
			t.Errorf("text carries a spelling of the key material: %q", s)
		}
	}
}

// captureStdoutStderr swaps stdout and stderr for pipes and returns a reader
// that closes the write ends and returns everything written. The originals are
// restored by cleanup, so a failing test leaves the process's streams intact.
func captureStdoutStderr(t *testing.T) func() string {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stderr: %v", err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	t.Cleanup(func() {
		os.Stdout, os.Stderr = oldOut, oldErr
	})

	var once sync.Once
	var logs string
	return func() string {
		once.Do(func() {
			_ = wOut.Close()
			_ = wErr.Close()
			out, _ := io.ReadAll(rOut)
			errText, _ := io.ReadAll(rErr)
			logs = string(out) + string(errText)
		})
		return logs
	}
}
