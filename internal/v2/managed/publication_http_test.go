package managed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pgsty/sow/internal/v2/state"
)

func TestHTTPPublicationVerifierOrdinaryGETRemainsAuthoritative(t *testing.T) {
	oldBody, newBody := []byte("old"), []byte("new")
	digest := sha256.Sum256(newBody)
	expected := state.GenerationFile{Path: "pool/p/package.rpm", Phase: "payload", Size: int64(len(newBody)), SHA256: hex.EncodeToString(digest[:])}
	regular, revalidated, refreshed := 0, 0, false
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.RawQuery != "" {
			t.Errorf("canonical cache key acquired a query: %s", request.URL.String())
		}
		if request.Header.Get("Cache-Control") == "no-cache" {
			revalidated++
			refreshed = true
			_, _ = response.Write(newBody)
			return
		}
		regular++
		if refreshed {
			_, _ = response.Write(newBody)
		} else {
			_, _ = response.Write(oldBody)
		}
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL + "/repo/")
	verifier := httpPublicationVerifier{
		client: server.Client(), base: base, maxCacheTTL: time.Second,
		sleep: func(context.Context, time.Duration) error { return nil },
	}
	if err := verifier.Verify(context.Background(), expected); err != nil {
		t.Fatal(err)
	}
	if regular != 2 || revalidated != 1 {
		t.Fatalf("ordinary=%d revalidated=%d", regular, revalidated)
	}
}

func TestHTTPPublicationVerifierBoundsTransientOversizeAndSlowBodies(t *testing.T) {
	t.Run("transient window", func(t *testing.T) {
		calls := 0
		server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
			calls++
			response.WriteHeader(http.StatusTooManyRequests)
		}))
		defer server.Close()
		base, _ := url.Parse(server.URL + "/")
		current := time.Date(2026, 8, 23, 0, 0, 0, 0, time.UTC)
		started := current
		verifier := httpPublicationVerifier{
			client: server.Client(), base: base, maxCacheTTL: 24 * time.Hour, transientRetryWindow: 500 * time.Millisecond,
			now:   func() time.Time { return current },
			sleep: func(_ context.Context, duration time.Duration) error { current = current.Add(duration); return nil },
		}
		expected := state.GenerationFile{Path: "pool/p/package.rpm", Phase: "payload", Size: 1, SHA256: strings.Repeat("a", 64)}
		if err := verifier.Verify(context.Background(), expected); err == nil || calls < 2 || current.Sub(started) != 500*time.Millisecond {
			t.Fatalf("calls=%d elapsed=%s err=%v", calls, current.Sub(started), err)
		}
	})

	t.Run("size plus one guard", func(t *testing.T) {
		body := []byte("oversize")
		digest := sha256.Sum256(body[:len(body)-1])
		server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { _, _ = response.Write(body) }))
		defer server.Close()
		base, _ := url.Parse(server.URL + "/")
		verifier := httpPublicationVerifier{client: server.Client(), base: base}
		expected := state.GenerationFile{Path: "pool/p/package.rpm", Phase: "payload", Size: int64(len(body) - 1), SHA256: hex.EncodeToString(digest[:])}
		if err := verifier.Verify(context.Background(), expected); err == nil {
			t.Fatal("oversized response passed")
		}
	})

	t.Run("slow progressive body has no total request timeout", func(t *testing.T) {
		// Exercise the real verifier and its idle monitor on a virtual clock.
		// A busy scheduler must not turn a 5 ms write interval into a timeout.
		synctest.Test(t, func(t *testing.T) {
			body := []byte("slow-progress")
			digest := sha256.Sum256(body)
			base, _ := url.Parse("https://repo.example.test/")
			client := newPublicVerificationClient(base)
			if client.Timeout != 0 {
				t.Fatalf("public client has total timeout %s", client.Timeout)
			}
			client.Transport = managedRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				reader, writer := io.Pipe()
				go func() {
					defer writer.Close()
					for _, value := range body {
						time.Sleep(5 * time.Millisecond)
						if _, err := writer.Write([]byte{value}); err != nil {
							return
						}
					}
				}()
				return &http.Response{StatusCode: http.StatusOK, Request: req, Body: reader, ContentLength: int64(len(body))}, nil
			})
			verifier := httpPublicationVerifier{client: client, base: base, readIdleTimeout: 20 * time.Millisecond}
			expected := state.GenerationFile{Path: "pool/p/package.rpm", Phase: "payload", Size: int64(len(body)), SHA256: hex.EncodeToString(digest[:])}
			start := time.Now()
			if err := verifier.Verify(context.Background(), expected); err != nil {
				t.Fatal(err)
			}
			if time.Since(start) <= verifier.readIdleTimeout {
				t.Fatal("stream did not cross the idle deadline")
			}
		})
	})
}

func TestHTTPPublicationVerifierAbsenceRetriesStale200UntilCanonical404(t *testing.T) {
	regular, revalidated, refreshed := 0, 0, false
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Cache-Control") == "no-cache" {
			revalidated++
			refreshed = true
			response.WriteHeader(http.StatusNotFound)
			return
		}
		regular++
		if refreshed {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = response.Write([]byte("stale"))
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL + "/repo/")
	verifier := httpPublicationVerifier{
		client: server.Client(), base: base, maxCacheTTL: time.Second,
		sleep: func(context.Context, time.Duration) error { return nil },
	}
	if err := verifier.VerifyAbsent(context.Background(), "pool/p/package.rpm"); err != nil {
		t.Fatal(err)
	}
	if regular != 2 || revalidated != 1 {
		t.Fatalf("absence ordinary=%d revalidated=%d", regular, revalidated)
	}
}

func TestHTTPPublicationVerifierAbsenceHonorsTTLAnd410(t *testing.T) {
	t.Run("TTL exhaustion", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { _, _ = response.Write([]byte("stale")) }))
		defer server.Close()
		base, _ := url.Parse(server.URL + "/")
		current := time.Now()
		verifier := httpPublicationVerifier{
			client: server.Client(), base: base, maxCacheTTL: 250 * time.Millisecond,
			now:   func() time.Time { return current },
			sleep: func(_ context.Context, duration time.Duration) error { current = current.Add(duration); return nil },
		}
		if err := verifier.VerifyAbsent(context.Background(), "pool/p/package.rpm"); err == nil {
			t.Fatal("stale 200 outlived TTL")
		}
	})

	t.Run("410 is absent", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusGone) }))
		defer server.Close()
		base, _ := url.Parse(server.URL + "/")
		verifier := httpPublicationVerifier{client: server.Client(), base: base}
		if err := verifier.VerifyAbsent(context.Background(), "pool/p/package.rpm"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestR2PublicAbsenceRemainsDisabled(t *testing.T) {
	backend := &r2PublicationBackend{}
	if err := backend.VerifyPublicAbsent(context.Background(), "pool/p/package.rpm"); !errors.Is(err, ErrRejected) {
		t.Fatalf("R2 absence error=%v", err)
	}
}

func TestPublicVerificationRedirects(t *testing.T) {
	request := func(raw string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	origin, cdn := request("http://repo.example.test"), request("https://cdn.example.test")
	c := newPublicVerificationClient(origin.URL)
	if err := c.CheckRedirect(cdn, []*http.Request{origin}); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckRedirect(request("http://mirror.example.test"), []*http.Request{origin, cdn}); err == nil {
		t.Fatal("accepted HTTPS downgrade on second hop")
	}
	for _, ip := range []string{"127.0.0.1:80", "[::1]:80", "169.254.1.2:80", "[fe80::1%eth0]:80", "0.0.0.0:80"} {
		if err := checkPublicDialAddress("tcp", ip, nil); err == nil {
			t.Errorf("accepted resolved address %s", ip)
		}
	}
	if err := checkPublicDialAddress("tcp", "192.0.2.42:443", nil); err != nil {
		t.Fatal(err)
	}
}
