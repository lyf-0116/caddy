// Package ratelimit provides source- and route-aware request and failure
// limits for HTTP handlers.
package ratelimit

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(&Handler{})
}

// Handler enforces token-bucket request limits and sliding-window failure
// limits. A handler instance is normally placed on one route; Zone can be
// set when several path values should share the same route bucket.
//
// The zero value is not useful. Limits are only enforced when events or
// failures are configured, so adding the module without configuration does
// not change request handling.
type Handler struct {
	// Zone is the route dimension included in every limiter key. When empty,
	// the request's URL path is used. Set a stable zone when the path contains
	// variable identifiers or when multiple routes should share one limit.
	Zone string `json:"zone,omitempty"`

	// Key is an optional Caddy placeholder expression for the source
	// dimension. When empty, Caddy's provisioned client_ip variable is used.
	// That variable is the direct peer address unless the direct peer is a
	// trusted proxy, so untrusted X-Forwarded-For headers cannot select a
	// bucket.
	Key string `json:"key,omitempty"`

	// Events is the number of tokens added every Window. Together with
	// Window it configures the sustained request rate.
	Events int `json:"events,omitempty"`

	// Window is the interval over which Events tokens are added.
	Window caddy.Duration `json:"window,omitempty"`

	// Burst is the maximum token-bucket capacity. It defaults to Events.
	Burst int `json:"burst,omitempty"`

	// Replicas is the number of Caddy instances sharing the same total
	// limit. Local token rates, burst capacities, and failure thresholds
	// are divided by this value (with a minimum of one token or failure).
	// This is an approximation; for an exact global limit, back the counters
	// with a shared store instead of independent process-local state.
	Replicas int `json:"replicas,omitempty"`

	// MaxFailures is the global number of failed responses allowed within
	// FailureWindow before the source and route are temporarily blocked.
	MaxFailures int `json:"max_failures,omitempty"`

	// FailureWindow is the sliding window used to count failed responses.
	// It defaults to 10m when MaxFailures is set.
	FailureWindow caddy.Duration `json:"failure_window,omitempty"`

	// BlockDuration is how long a failure-triggered block remains active.
	// It defaults to FailureWindow.
	BlockDuration caddy.Duration `json:"block_duration,omitempty"`

	// FailureStatuses are response status codes counted as failures.
	// Defaults to 401 and 403 when MaxFailures is set.
	FailureStatuses []int `json:"failure_statuses,omitempty"`

	// SweepInterval is how often idle limiter state is removed. Defaults
	// to one minute.
	SweepInterval caddy.Duration `json:"sweep_interval,omitempty"`

	logger  *zap.Logger
	nowFunc func() time.Time
	runtime atomic.Pointer[runtimeState]
}

// CaddyModule returns the Caddy module information.
func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.rate_limit",
		New: func() caddy.Module { return new(Handler) },
	}
}

// Provision sets defaults and starts the idle-state sweeper.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger()
	return h.prepare(ctx.Context)
}

// Validate checks the handler configuration after provisioning.
func (h *Handler) Validate() error {
	return h.prepare(nil)
}

type runtimeState struct {
	initOnce   sync.Once
	initErr    error
	states     sync.Map
	rate       float64
	capacity   float64
	failLimit  int
	failWindow time.Duration
	blockTime  time.Duration
	statuses   map[int]struct{}
	retention  time.Duration
}

func (h *Handler) state() *runtimeState {
	if state := h.runtime.Load(); state != nil {
		return state
	}
	state := &runtimeState{}
	if h.runtime.CompareAndSwap(nil, state) {
		return state
	}
	return h.runtime.Load()
}

func (h *Handler) prepare(ctx context.Context) error {
	state := h.state()
	state.initOnce.Do(func() {
		state.initErr = h.build(state, ctx)
	})
	return state.initErr
}

func (h *Handler) build(state *runtimeState, ctx context.Context) error {
	if h.Events < 0 {
		return errors.New("events must not be negative")
	}
	if h.Burst < 0 {
		return errors.New("burst must not be negative")
	}
	if h.MaxFailures < 0 {
		return errors.New("max_failures must not be negative")
	}
	if h.Replicas == 0 {
		h.Replicas = 1
	}
	if h.Replicas < 0 {
		return errors.New("replicas must be positive")
	}
	if h.Window < 0 || h.FailureWindow < 0 || h.BlockDuration < 0 || h.SweepInterval < 0 {
		return errors.New("durations must not be negative")
	}
	if h.Events == 0 && h.Burst != 0 {
		return errors.New("burst requires events and window")
	}
	if h.Events > 0 && h.Window <= 0 {
		return errors.New("window must be positive when events is set")
	}

	replicas := h.Replicas
	if h.Events > 0 {
		window := time.Duration(h.Window)
		burst := h.Burst
		if burst == 0 {
			burst = h.Events
		}
		state.rate = float64(h.Events) / window.Seconds() / float64(replicas)
		state.capacity = float64(ceilDiv(burst, replicas))
	}

	if h.MaxFailures > 0 {
		state.failLimit = ceilDiv(h.MaxFailures, replicas)
		state.failWindow = time.Duration(h.FailureWindow)
		if state.failWindow == 0 {
			state.failWindow = 10 * time.Minute
		}
		state.blockTime = time.Duration(h.BlockDuration)
		if state.blockTime == 0 {
			state.blockTime = state.failWindow
		}
		state.statuses = make(map[int]struct{}, len(h.FailureStatuses))
		if len(h.FailureStatuses) == 0 {
			state.statuses[http.StatusUnauthorized] = struct{}{}
			state.statuses[http.StatusForbidden] = struct{}{}
		} else {
			for _, status := range h.FailureStatuses {
				if status < 100 || status > 599 {
					return errors.New("failure statuses must be valid HTTP status codes")
				}
				state.statuses[status] = struct{}{}
			}
		}
	}

	sweepInterval := time.Duration(h.SweepInterval)
	if sweepInterval == 0 {
		sweepInterval = time.Minute
	}

	bucketTTL := time.Duration(h.Window)
	if state.rate > 0 {
		if ttl := time.Duration(state.capacity / state.rate * float64(time.Second)); ttl > bucketTTL {
			bucketTTL = ttl
		}
	}
	state.retention = maxDuration(time.Duration(h.Window), state.failWindow, state.blockTime, bucketTTL, time.Minute)

	if ctx != nil {
		go h.sweepLoop(ctx, state, sweepInterval)
	}
	return nil
}

// ServeHTTP enforces the configured limits before calling next and records
// configured upstream failure responses after next returns.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if err := h.prepare(nil); err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}
	state := h.state()

	now := h.currentTime()
	key := h.sourceKey(r) + "\x00" + h.routeKey(r)
	limiter := state.stateForKey(key)

	limiter.mu.Lock()
	limiter.lastSeen = now
	if !limiter.blockedUntil.IsZero() && limiter.blockedUntil.After(now) {
		retryAfter := limiter.blockedUntil.Sub(now)
		limiter.mu.Unlock()
		h.setRetryAfter(w, retryAfter)
		h.log().Info("rate limit blocked source after failures",
			zap.String("zone", h.Zone),
			zap.Duration("retry_after", retryAfter))
		return caddyhttp.Error(http.StatusTooManyRequests, nil)
	}
	if state.rate > 0 {
		allowed, retryAfter := limiter.bucket.allow(now, state.rate, state.capacity)
		if !allowed {
			limiter.mu.Unlock()
			h.setRetryAfter(w, retryAfter)
			h.log().Info("rate limit exceeded request rate",
				zap.String("zone", h.Zone),
				zap.Duration("retry_after", retryAfter))
			return caddyhttp.Error(http.StatusTooManyRequests, nil)
		}
	}
	limiter.mu.Unlock()

	var handlerErr error
	status := 0
	if state.failLimit > 0 {
		recorder := caddyhttp.NewResponseRecorder(w, nil, nil)
		handlerErr = next.ServeHTTP(recorder, r)
		status = recorder.Status()
	} else {
		handlerErr = next.ServeHTTP(w, r)
	}

	if state.failLimit > 0 {
		if status == 0 && handlerErr != nil {
			var httpErr caddyhttp.HandlerError
			if errors.As(handlerErr, &httpErr) {
				status = httpErr.StatusCode
			}
		}
		if status == 0 {
			status = http.StatusOK
		}
		h.recordCompletion(state, limiter, now, status)
	}

	return handlerErr
}

func (h *Handler) recordCompletion(runtime *runtimeState, limiter *limitState, now time.Time, status int) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()

	cutoff := now.Add(-runtime.failWindow)
	kept := limiter.failures[:0]
	for _, failedAt := range limiter.failures {
		if failedAt.After(cutoff) {
			kept = append(kept, failedAt)
		}
	}
	limiter.failures = kept

	if _, failure := runtime.statuses[status]; failure {
		limiter.failures = append(limiter.failures, now)
		if len(limiter.failures) >= runtime.failLimit {
			limiter.blockedUntil = now.Add(runtime.blockTime)
			limiter.failures = limiter.failures[:0]
		}
		return
	}

	if status < http.StatusBadRequest {
		limiter.failures = limiter.failures[:0]
	}
}

func (h *Handler) sourceKey(r *http.Request) string {
	if strings.TrimSpace(h.Key) != "" {
		if repl, ok := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer); ok {
			if expanded := strings.TrimSpace(repl.ReplaceAll(h.Key, "")); expanded != "" {
				return expanded
			}
		} else {
			return h.Key
		}
	}
	return clientSourceKey(r)
}

func (h *Handler) routeKey(r *http.Request) string {
	if h.Zone != "" {
		return h.Zone
	}
	if r.URL != nil && r.URL.Path != "" {
		return r.URL.Path
	}
	return "*"
}

func clientSourceKey(r *http.Request) string {
	if clientIP, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && clientIP != "" {
		return canonicalHost(clientIP)
	}
	return canonicalHost(r.RemoteAddr)
}

func canonicalHost(addr string) string {
	if addr == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	addr = strings.Trim(addr, "[]")
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip.String()
	}
	return addr
}

func (s *runtimeState) stateForKey(key string) *limitState {
	value, _ := s.states.LoadOrStore(key, &limitState{})
	return value.(*limitState)
}

func (h *Handler) currentTime() time.Time {
	if h.nowFunc != nil {
		return h.nowFunc()
	}
	return time.Now()
}

func (h *Handler) setRetryAfter(w http.ResponseWriter, retryAfter time.Duration) {
	seconds := int(math.Ceil(retryAfter.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("X-RateLimit-Remaining", "0")
}

func (h *Handler) log() *zap.Logger {
	if h.logger != nil {
		return h.logger
	}
	return caddy.Log().Named("handlers.rate_limit")
}

func (h *Handler) sweepLoop(ctx context.Context, state *runtimeState, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.sweep(state)
		}
	}
}

func (h *Handler) sweep(runtime *runtimeState) {
	now := h.currentTime()
	runtime.states.Range(func(key, value any) bool {
		limiter := value.(*limitState)
		limiter.mu.Lock()
		expired := limiter.blockedUntil.Before(now) &&
			(now.Sub(limiter.lastSeen) > runtime.retention)
		limiter.mu.Unlock()
		if expired {
			runtime.states.Delete(key)
		}
		return true
	})
}

type limitState struct {
	mu           sync.Mutex
	bucket       tokenBucket
	failures     []time.Time
	blockedUntil time.Time
	lastSeen     time.Time
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

// allow consumes one token when available. rate is in tokens per second and
// capacity is the maximum burst. The returned duration is the estimated wait
// for the next token when the request is denied.
func (b *tokenBucket) allow(now time.Time, rate, capacity float64) (bool, time.Duration) {
	if b.last.IsZero() {
		b.last = now
		b.tokens = capacity
	} else if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(capacity, b.tokens+elapsed*rate)
		b.last = now
	}

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	if rate <= 0 {
		return false, time.Hour
	}
	wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
	if wait <= 0 {
		wait = time.Nanosecond
	}
	return false, wait
}

func ceilDiv(value, divisor int) int {
	if divisor <= 0 {
		return value
	}
	return (value + divisor - 1) / divisor
}

func maxDuration(values ...time.Duration) time.Duration {
	var max time.Duration
	for _, value := range values {
		if value > max {
			max = value
		}
	}
	return max
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.Validator             = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
