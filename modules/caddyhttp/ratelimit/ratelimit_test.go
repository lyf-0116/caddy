package ratelimit

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type requestSpec struct {
	remoteAddr      string
	forwardedFor    string
	trustedClientIP string
	path            string
}

func provisionForTest(t *testing.T, h *Handler, now *time.Time) {
	t.Helper()
	if now != nil {
		h.nowFunc = func() time.Time { return *now }
	}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision() error = %v", err)
	}
	h.logger = zap.NewNop()
}

func performRequest(t *testing.T, h *Handler, spec requestSpec, next caddyhttp.Handler) (*httptest.ResponseRecorder, error) {
	t.Helper()
	if next == nil {
		next = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusOK)
			return nil
		})
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.com"+spec.path, nil)
	req.RemoteAddr = spec.remoteAddr
	if spec.forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", spec.forwardedFor)
	}

	ctx := context.WithValue(req.Context(), caddyhttp.VarsCtxKey, make(map[string]any))
	req = req.WithContext(ctx)
	if spec.trustedClientIP != "" {
		caddyhttp.SetVar(req.Context(), caddyhttp.ClientIPVarKey, spec.trustedClientIP)
	}

	recorder := httptest.NewRecorder()
	err := h.ServeHTTP(recorder, req, next)
	return recorder, err
}

func assertDenied(t *testing.T, recorder *httptest.ResponseRecorder, err error) {
	t.Helper()
	var httpErr caddyhttp.HandlerError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected caddyhttp.HandlerError, got %T: %v", err, err)
	}
	if httpErr.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", httpErr.StatusCode, http.StatusTooManyRequests)
	}
	retryAfter := recorder.Header().Get("Retry-After")
	if retryAfter == "" {
		t.Fatal("Retry-After header was not set")
	}
	if seconds, err := strconv.Atoi(retryAfter); err != nil || seconds < 1 {
		t.Fatalf("Retry-After = %q, want positive integer seconds", retryAfter)
	}
}

func assertAllowed(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("expected request to be allowed, got %v", err)
	}
}

func TestTokenBucketIsolatesSourceAndRoute(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := &Handler{
		Events: 1,
		Window: caddy.Duration(time.Minute),
		Burst:  1,
	}
	provisionForTest(t, h, &now)

	sourceA := requestSpec{remoteAddr: "203.0.113.10:4000", path: "/login"}
	sourceB := requestSpec{remoteAddr: "203.0.113.11:4000", path: "/login"}

	_, err := performRequest(t, h, sourceA, nil)
	assertAllowed(t, err)

	recorder, err := performRequest(t, h, sourceA, nil)
	assertDenied(t, recorder, err)

	_, err = performRequest(t, h, sourceB, nil)
	assertAllowed(t, err)

	otherRoute := sourceA
	otherRoute.path = "/forgot-password"
	_, err = performRequest(t, h, otherRoute, nil)
	assertAllowed(t, err)
}

func TestTokenBucketRefillsOverTime(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := &Handler{
		Zone:   "login",
		Events: 2,
		Window: caddy.Duration(time.Second),
		Burst:  2,
	}
	provisionForTest(t, h, &now)

	spec := requestSpec{remoteAddr: "203.0.113.20:5000", path: "/login"}
	for range 2 {
		_, err := performRequest(t, h, spec, nil)
		assertAllowed(t, err)
	}
	recorder, err := performRequest(t, h, spec, nil)
	assertDenied(t, recorder, err)

	now = now.Add(500 * time.Millisecond)
	_, err = performRequest(t, h, spec, nil)
	assertAllowed(t, err)
}

func TestUntrustedForwardedHeaderDoesNotChangeSourceKey(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := &Handler{Events: 1, Window: caddy.Duration(time.Minute), Burst: 1}
	provisionForTest(t, h, &now)

	base := requestSpec{
		remoteAddr:   "198.51.100.1:1234",
		forwardedFor: "1.1.1.1",
		path:         "/login",
	}
	_, err := performRequest(t, h, base, nil)
	assertAllowed(t, err)

	spoofed := base
	spoofed.forwardedFor = "2.2.2.2"
	recorder, err := performRequest(t, h, spoofed, nil)
	assertDenied(t, recorder, err)

	otherDirectPeer := base
	otherDirectPeer.remoteAddr = "198.51.100.2:1234"
	_, err = performRequest(t, h, otherDirectPeer, nil)
	assertAllowed(t, err)
}

func TestTrustedClientIPVariableSelectsForwardedSource(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := &Handler{Events: 1, Window: caddy.Duration(time.Minute), Burst: 1}
	provisionForTest(t, h, &now)

	trusted := requestSpec{
		remoteAddr:      "198.51.100.1:1234",
		forwardedFor:    "203.0.113.9",
		trustedClientIP: "203.0.113.9",
		path:            "/login",
	}
	_, err := performRequest(t, h, trusted, nil)
	assertAllowed(t, err)

	second := trusted
	second.forwardedFor = "203.0.113.66"
	recorder, err := performRequest(t, h, second, nil)
	assertDenied(t, recorder, err)

	otherClient := trusted
	otherClient.trustedClientIP = "203.0.113.10"
	_, err = performRequest(t, h, otherClient, nil)
	assertAllowed(t, err)
}

func TestFailureLimitBlocksThenExpires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := &Handler{
		Zone:          "login",
		MaxFailures:   2,
		FailureWindow: caddy.Duration(time.Minute),
		BlockDuration: caddy.Duration(30 * time.Second),
	}
	provisionForTest(t, h, &now)

	upstreamCalls := 0
	upstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		upstreamCalls++
		w.WriteHeader(http.StatusUnauthorized)
		return nil
	})
	spec := requestSpec{remoteAddr: "203.0.113.30:1000", path: "/login"}

	for range 2 {
		recorder, err := performRequest(t, h, spec, upstream)
		assertAllowed(t, err)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("upstream status = %d, want 401", recorder.Code)
		}
	}

	recorder, err := performRequest(t, h, spec, upstream)
	assertDenied(t, recorder, err)
	if recorder.Header().Get("Retry-After") != "30" {
		t.Fatalf("Retry-After = %q, want 30", recorder.Header().Get("Retry-After"))
	}
	if upstreamCalls != 2 {
		t.Fatalf("upstream calls = %d, want 2 before block", upstreamCalls)
	}

	now = now.Add(31 * time.Second)
	_, err = performRequest(t, h, spec, upstream)
	assertAllowed(t, err)
	if upstreamCalls != 3 {
		t.Fatalf("upstream calls = %d, want 3 after block expiry", upstreamCalls)
	}
}

func TestSuccessfulResponseResetsFailureCount(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	h := &Handler{MaxFailures: 2, FailureWindow: caddy.Duration(time.Minute)}
	provisionForTest(t, h, &now)

	upstreamCalls := 0
	upstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		switch upstreamCalls {
		case 0:
			w.WriteHeader(http.StatusUnauthorized)
		case 1:
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
		upstreamCalls++
		return nil
	})
	spec := requestSpec{remoteAddr: "203.0.113.40:1000", path: "/login"}

	for range 4 {
		_, err := performRequest(t, h, spec, upstream)
		assertAllowed(t, err)
	}

	recorder, err := performRequest(t, h, spec, upstream)
	assertDenied(t, recorder, err)
	if upstreamCalls != 4 {
		t.Fatalf("upstream calls = %d, want four responses before block", upstreamCalls)
	}
}

func TestReplicaCountScalesLocalLimits(t *testing.T) {
	h := &Handler{
		Events:      10,
		Window:      caddy.Duration(time.Second),
		Burst:       10,
		Replicas:    3,
		MaxFailures: 10,
	}
	provisionForTest(t, h, nil)

	runtime := h.state()
	if runtime.capacity != 4 {
		t.Fatalf("capacity = %v, want 4", runtime.capacity)
	}
	if math.Abs(runtime.rate-10.0/3.0) > 0.000_001 {
		t.Fatalf("rate = %v, want %v", runtime.rate, 10.0/3.0)
	}
	if runtime.failLimit != 4 {
		t.Fatalf("failure limit = %d, want 4", runtime.failLimit)
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	input := `rate_limit {
		zone login
		key {http.vars.client_ip}
		events 5
		window 1m
		burst 10
		replicas 2
		failures 3
		failure_window 10m
		block_duration 15m
		failure_statuses 401 403 422
	}`
	d := caddyfile.NewTestDispenser(input)
	var h Handler
	if err := h.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile() error = %v", err)
	}

	if h.Zone != "login" {
		t.Errorf("Zone = %q, want login", h.Zone)
	}
	if h.Key != "{http.vars.client_ip}" {
		t.Errorf("Key = %q", h.Key)
	}
	if h.Events != 5 || h.Burst != 10 || h.Replicas != 2 || h.MaxFailures != 3 {
		t.Errorf("integer fields not parsed: events=%d burst=%d replicas=%d failures=%d",
			h.Events, h.Burst, h.Replicas, h.MaxFailures)
	}
	if time.Duration(h.Window) != time.Minute {
		t.Errorf("Window = %v, want 1m", time.Duration(h.Window))
	}
	if time.Duration(h.FailureWindow) != 10*time.Minute {
		t.Errorf("FailureWindow = %v, want 10m", time.Duration(h.FailureWindow))
	}
	if time.Duration(h.BlockDuration) != 15*time.Minute {
		t.Errorf("BlockDuration = %v, want 15m", time.Duration(h.BlockDuration))
	}
	if len(h.FailureStatuses) != 3 || h.FailureStatuses[2] != http.StatusUnprocessableEntity {
		t.Errorf("FailureStatuses = %v, want 401 403 422", h.FailureStatuses)
	}
}

func TestUnmarshalCaddyfileInlineArguments(t *testing.T) {
	d := caddyfile.NewTestDispenser(`rate_limit 7 30s 14`)
	var h Handler
	if err := h.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile() error = %v", err)
	}
	if h.Events != 7 || time.Duration(h.Window) != 30*time.Second || h.Burst != 14 {
		t.Fatalf("inline arguments not parsed: events=%d window=%v burst=%d", h.Events, h.Window, h.Burst)
	}
}
