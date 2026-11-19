package etsi

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// notATransport stands in for an embedding application that replaced
// http.DefaultTransport with something that is not a *http.Transport. The
// client used to assert the type and panic on the spot.
type notATransport struct{}

func (notATransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

// TestNewSurvivesAnUnclonableDefaultTransport pins the checked assertion: with
// no *http.Transport to clone, the client is still built — with its own
// transport, its pinned CA, and no panic (W5d).
func TestNewSurvivesAnUnclonableDefaultTransport(t *testing.T) {
	saved := http.DefaultTransport
	http.DefaultTransport = notATransport{}
	t.Cleanup(func() { http.DefaultTransport = saved })

	kme, err := New(Config{BaseURL: "http://kme.invalid", LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true})
	if err != nil {
		t.Fatalf("New with an unclonable default transport: %v", err)
	}
	tr, ok := kme.client.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("transport = %T, want the fallback *http.Transport", kme.client.Transport)
	}
	if tr.TLSClientConfig == nil {
		t.Error("the fallback transport lost the pinned tls config")
	}
}

// TestNewRefusesABaseURLWithAQueryOrFragment pins the construction guard: the
// base is a prefix that every route is built from, and the fetch route adds its
// own key_ID query, so a base that already carries a query or a fragment would
// end up mangled into the middle of a request URL (W5d).
func TestNewRefusesABaseURLWithAQueryOrFragment(t *testing.T) {
	for _, raw := range []string{
		"http://kme.invalid/?admin=1",
		"http://kme.invalid/api/v1#frag",
		"http://kme.invalid/keys?x=1/",
	} {
		_, err := New(Config{BaseURL: raw, LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true})
		if err == nil {
			t.Errorf("New(%q) accepted a base url with a query or fragment", raw)
			continue
		}
		if !strings.Contains(err.Error(), "query") && !strings.Contains(err.Error(), "fragment") {
			t.Errorf("New(%q) err = %q, want it to name the query or the fragment", raw, err)
		}
	}

	// A trailing slash and a plain path stay fine: the guard is about a query
	// or fragment, not about shape.
	if _, err := New(Config{BaseURL: "http://kme.invalid/api/v1/", LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true}); err != nil {
		t.Errorf("New with a path base url: %v", err)
	}
}

// TestFetchRefusesARedirectToAnotherAuthority pins the W5d authority bound over
// the wire: the KME is one named entity pinned by one CA, so a bounce to a
// different host may not carry this client's certificate and key request.
func TestFetchRefusesARedirectToAnotherAuthority(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the client followed a redirect to another authority")
	}))
	t.Cleanup(other.Close)

	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(home.Close)

	kme, err := New(Config{BaseURL: home.URL, LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = kme.FetchKey(context.Background(), testKeyID)
	if err == nil || !strings.Contains(err.Error(), "key management entity") {
		t.Fatalf("FetchKey error = %v, want the authority refusal", err)
	}
}

// TestFetchFollowsARedirectWithinTheConfiguredAuthority pins the shape that is
// still allowed: the same host and port, a method-preserving hop.
func TestFetchFollowsARedirectWithinTheConfiguredAuthority(t *testing.T) {
	material := bytes.Repeat([]byte{0x33}, KeyLen)
	var homeURL string
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("hop") == "1" {
			writeKeys(w, []testKeyEntry{{KeyID: testKeyID, Key: base64.StdEncoding.EncodeToString(material)}})
			return
		}
		http.Redirect(w, r, homeURL+r.URL.Path+"&hop=1", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(home.Close)
	homeURL = home.URL + "/api/v1/keys/peer-sae-b/dec_keys?key_ID="

	kme, err := New(Config{BaseURL: home.URL, LocalSAE: "local-sae-a", PeerSAE: testPeerSAE, InsecureHTTP: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := kme.FetchKey(context.Background(), testKeyID)
	if err != nil {
		t.Fatalf("FetchKey across a same-authority redirect: %v", err)
	}
	if len(got) != KeyLen {
		t.Errorf("material is %d bytes, want %d", len(got), KeyLen)
	}
}

// TestRedirectPolicy pins the redirect rules directly, including the two that
// are awkward to drive over the wire: the hop bound and the split between a
// host and the same host on another port.
func TestRedirectPolicy(t *testing.T) {
	home := mustParse(t, "https://kme.invalid")

	post := mustRequest(t, http.MethodPost, "https://kme.invalid/api/v1/keys/p/enc_keys")
	get := mustRequest(t, http.MethodGet, "https://kme.invalid/api/v1/keys/p/dec_keys")

	// A chain of nine hops: the tenth is still allowed, the eleventh is not.
	nine := make([]*http.Request, 0, 10)
	for i := 0; i < 9; i++ {
		nine = append(nine, get)
	}

	cases := []struct {
		name    string
		via     []*http.Request
		target  string
		wantErr string
	}{
		{name: "same authority", via: []*http.Request{get}, target: "https://kme.invalid:443/api/v1/keys/p/dec_keys"},
		{name: "host name case", via: []*http.Request{get}, target: "https://KME.Invalid/api/v1/keys/p/dec_keys"},
		{name: "other host refused", via: []*http.Request{get}, target: "https://elsewhere.invalid/k", wantErr: "key management entity"},
		{name: "other port refused", via: []*http.Request{get}, target: "https://kme.invalid:8443/k", wantErr: "key management entity"},
		{name: "explicit default port is the same server", via: []*http.Request{get}, target: "https://user@kme.invalid:443/k"},
		{name: "tenth hop allowed", via: nine, target: "https://kme.invalid/k"},
		{name: "eleventh hop refused", via: append(nine, get), target: "https://kme.invalid/k", wantErr: "more than"},
		{name: "post to get refused", via: []*http.Request{post}, target: "https://kme.invalid/api/v1/keys/p/enc_keys", wantErr: "into a get"},
		{name: "post with method kept", via: []*http.Request{post}, target: "https://kme.invalid/api/v1/keys/p/enc_keys"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := mustRequest(t, http.MethodGet, tc.target)
			if tc.name == "post with method kept" {
				next = mustRequest(t, http.MethodPost, tc.target)
			}
			err := redirectPolicy(false, home)(next, tc.via)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("policy refused %s: %v", tc.target, err)
			case tc.wantErr != "" && err == nil:
				t.Errorf("policy accepted %s, want an error naming %q", tc.target, tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Errorf("err = %v, want it to name %q", err, tc.wantErr)
			}
		})
	}
}

// mustParse parses a URL or fails the test.
func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

// mustRequest builds a request or fails the test.
func mustRequest(t *testing.T, method, raw string) *http.Request {
	t.Helper()
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("{}")
	}
	req, err := http.NewRequest(method, raw, body)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, raw, err)
	}
	return req
}
