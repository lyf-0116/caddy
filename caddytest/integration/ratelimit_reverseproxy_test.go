package integration

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
)

func TestRateLimitTokenBucketWithReverseProxy(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	upstreamPort := upstream.Listener.Addr().(*net.TCPAddr).Port

	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		grace_period 1ns
	}
	http://localhost:9080 {
		rate_limit /login {
			zone login
			events 2
			window 1m
		}
		reverse_proxy 127.0.0.1:%d
	}
	`, upstreamPort), "caddyfile")

	for range 2 {
		assertRateLimitProxyRequest(t, tester, http.StatusOK)
	}

	response := assertRateLimitProxyRequest(t, tester, http.StatusTooManyRequests)
	if retryAfter := response.Header.Get("Retry-After"); retryAfter == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}
	if calls := upstreamCalls.Load(); calls != 2 {
		t.Fatalf("upstream calls = %d, want 2", calls)
	}
}

func TestRateLimitFailureCountWithReverseProxy(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(upstream.Close)
	upstreamPort := upstream.Listener.Addr().(*net.TCPAddr).Port

	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		grace_period 1ns
	}
	http://localhost:9080 {
		rate_limit /login {
			zone login-failures
			events 100
			window 1m
			failures 2
			failure_window 10m
			block_duration 10m
		}
		reverse_proxy 127.0.0.1:%d
	}
	`, upstreamPort), "caddyfile")

	for range 2 {
		assertRateLimitProxyRequest(t, tester, http.StatusUnauthorized)
	}

	response := assertRateLimitProxyRequest(t, tester, http.StatusTooManyRequests)
	if retryAfter := response.Header.Get("Retry-After"); retryAfter == "" {
		t.Fatal("expected Retry-After header after failure threshold")
	}
	if calls := upstreamCalls.Load(); calls != 2 {
		t.Fatalf("upstream calls = %d, want only two failed upstream calls", calls)
	}
}

func TestRateLimitUntrustedForwardedHeaderDoesNotPartitionBucket(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	upstreamPort := upstream.Listener.Addr().(*net.TCPAddr).Port

	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port 9080
		grace_period 1ns
	}
	http://localhost:9080 {
		rate_limit /login {
			zone login-spoof
			events 1
			window 1m
		}
		reverse_proxy 127.0.0.1:%d
	}
	`, upstreamPort), "caddyfile")

	for _, forwardedFor := range []string{"1.1.1.1", "2.2.2.2"} {
		request, err := http.NewRequest(http.MethodPost, "http://localhost:9080/login", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("X-Forwarded-For", forwardedFor)
		response, err := tester.Client.Do(request)
		if err != nil {
			t.Fatalf("request with XFF %s failed: %v", forwardedFor, err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if forwardedFor == "1.1.1.1" && response.StatusCode != http.StatusOK {
			t.Fatalf("first request status = %d, want 200", response.StatusCode)
		}
		if forwardedFor == "2.2.2.2" && response.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("spoofed second request status = %d, want 429", response.StatusCode)
		}
	}
	if calls := upstreamCalls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
}

func assertRateLimitProxyRequest(t *testing.T, tester *caddytest.Tester, wantStatus int) *http.Response {
	t.Helper()
	response, err := tester.Client.Post("http://localhost:9080/login", "text/plain", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d", response.StatusCode, wantStatus)
	}
	return response
}
