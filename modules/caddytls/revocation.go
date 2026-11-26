package caddytls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/ocsp"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// Revocation checking answers a question that plain chain verification does
// not: has a certificate been revoked by its issuer before it expires? The
// standard library verifies chains but deliberately does not consult CRL or
// OCSP, so this type fills that gap for both incoming client certificates
// (mTLS client authentication) and outgoing connections to upstream servers.
//
// It is disabled by default and must be enabled explicitly. When enabled,
// three outcomes are always distinguished so that operators can tell a
// connectivity/configuration problem apart from a genuinely revoked
// certificate:
//
//   - good:      a trusted CRL or OCSP response attests the cert is not revoked
//   - revoked:   a trusted source confirms the cert is revoked (always denied)
//   - unknown:   no trustworthy answer could be obtained (fetch/parse/signature)
//
// The unknown outcome is governed by FailurePolicy: "fail_closed" (the
// default) rejects the connection, while "fail_open" allows it but logs the
// unavailable status loudly. A confirmed revoked certificate is never allowed.
type RevocationConfig struct {
	// Enables revocation checking. It is false by default, so revocation is
	// off unless explicitly turned on. When this block is expressed as a
	// Caddyfile `revocation` or `tls_revocation` directive, writing the
	// directive sets this to true unless an explicit `enabled off` is given.
	// JSON configuration must set this to true.
	Enabled bool `json:"enabled,omitempty"`

	// Timeout for fetching a single CRL or contacting an OCSP responder.
	// Default: 5s.
	Timeout caddy.Duration `json:"timeout,omitempty"`

	// CacheDuration bounds how long a fetched CRL or OCSP response is reused.
	// The response's own NextUpdate time is also respected, so entries never
	// live past their stated freshness. Default: 1h. A negative duration
	// disables caching.
	CacheDuration caddy.Duration `json:"cache_duration,omitempty"`

	// FailurePolicy determines what happens when the revocation status cannot
	// be determined (as opposed to a confirmed revocation). Accepted values:
	//
	//   - "fail_closed" (default): reject the handshake; aliases: "deny",
	//     "reject", "hard", "closed"
	//   - "fail_open": allow the handshake but log the unavailable status at
	//     WARN level; aliases: "allow", "permit", "soft", "open"
	//
	// A confirmed revoked certificate is rejected regardless of this policy.
	FailurePolicy string `json:"failure_policy,omitempty"`

	// CRL configures Certificate Revocation List checking. CRL is the primary
	// mechanism and is enabled by default once revocation is enabled.
	CRL *CRLRevocationConfig `json:"crl,omitempty"`

	// OCSP configures Online Certificate Status Protocol checking. OCSP is
	// optional and is only used when enabled; when CRL does not yield a
	// definitive answer, OCSP is consulted as a fallback.
	OCSP *OCSPRevocationConfig `json:"ocsp,omitempty"`

	logger     *zap.Logger
	httpClient *http.Client
	cache      *revocationCache
	failOpen   bool
}

// CRLRevocationConfig configures CRL retrieval.
type CRLRevocationConfig struct {
	// Enabled controls CRL checking. Defaults to true when revocation is
	// enabled; set to false to use OCSP only.
	Enabled *bool `json:"enabled,omitempty"`

	// URLs are additional http(s) locations of DER or PEM CRLs to consult.
	// When empty (and Files is empty), the certificate's CRL Distribution
	// Points extension is used.
	URLs []string `json:"urls,omitempty"`

	// Files are local paths (or file:// URLs) to DER or PEM CRLs. Local CRLs
	// are read on every check and are useful for offline deployments that
	// distribute CRLs out-of-band.
	Files []string `json:"files,omitempty"`
}

// OCSPRevocationConfig configures OCSP checking.
type OCSPRevocationConfig struct {
	// Enabled turns on OCSP. Default false.
	Enabled bool `json:"enabled,omitempty"`

	// ResponderURL overrides the OCSP responder URL embedded in the
	// certificate (the Authority Information Access extension).
	ResponderURL string `json:"responder_url,omitempty"`
}

// RevocationStatus categorizes the result of a revocation check.
type RevocationStatus string

const (
	// RevocationGood means a trusted source reports the certificate as good.
	RevocationGood RevocationStatus = "good"

	// RevocationRevoked means a trusted source confirms revocation.
	RevocationRevoked RevocationStatus = "revoked"

	// RevocationUnknown means no trustworthy conclusion could be reached.
	RevocationUnknown RevocationStatus = "unknown"
)

// Sentinel errors so callers can distinguish "revoked" from "unavailable"
// with errors.Is without matching error strings.
var (
	// ErrCertificateRevoked is returned when a certificate is confirmed revoked.
	ErrCertificateRevoked = errors.New("certificate has been revoked")

	// ErrRevocationUnavailable is wrapped when status could not be determined
	// and the failure policy rejects the connection.
	ErrRevocationUnavailable = errors.New("revocation status unavailable")

	errNoRevocationSource = errors.New("no CRL or OCSP source produced a result")
)

// RevocationError is returned when revocation enforcement rejects a
// connection. Its Status says whether the certificate was confirmed revoked or
// its status was merely unavailable, and it wraps the underlying cause.
type RevocationError struct {
	// Status is either RevocationRevoked or RevocationUnknown.
	Status RevocationStatus

	// Source is the mechanism that produced a definitive result ("crl" or
	// "ocsp"), when known.
	Source string

	// Detail is a short, human-readable explanation.
	Detail string

	// Err is the underlying fetch/parse/validation error, if any.
	Err error
}

func (e *RevocationError) Error() string {
	var prefix string
	switch e.Status {
	case RevocationRevoked:
		prefix = ErrCertificateRevoked.Error()
	case RevocationUnknown:
		prefix = ErrRevocationUnavailable.Error()
	case RevocationGood:
		prefix = "certificate revocation check passed"
	default:
		prefix = "certificate revocation error"
	}
	msg := prefix
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap exposes both the status sentinel and the underlying cause so that
// errors.Is can match ErrCertificateRevoked, ErrRevocationUnavailable, and
// any wrapped transport/parsing error.
func (e *RevocationError) Unwrap() []error {
	var errs []error
	if e.Status == RevocationRevoked {
		errs = append(errs, ErrCertificateRevoked)
	} else {
		errs = append(errs, ErrRevocationUnavailable)
	}
	if e.Err != nil {
		errs = append(errs, e.Err)
	}
	return errs
}

// RevocationResult is the non-fatal outcome of evaluating a certificate.
type RevocationResult struct {
	// Status is good, revoked, or unknown.
	Status RevocationStatus

	// Source is "crl" or "ocsp" for definitive results.
	Source string

	// Detail is a human-readable location or explanation.
	Detail string

	// Err aggregates the problems that led to an unknown status.
	Err error
}

const (
	defaultRevocationTimeout  = 5 * time.Second
	defaultRevocationCacheTTL = time.Hour
	maxRevocationResponseSize = 64 << 20 // 64 MiB sanity bound for a CRL/OCSP response
)

// Provision initializes logging, HTTP client, cache, and policy defaults.
func (rc *RevocationConfig) Provision(ctx caddy.Context) error {
	return rc.setup(ctx.Logger().Named("revocation"))
}

// setup applies defaults and prepares internal fields. A nil logger is
// tolerated so the checker is usable directly in unit tests.
func (rc *RevocationConfig) setup(logger *zap.Logger) error {
	if rc == nil {
		return nil
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	rc.logger = logger

	if rc.Timeout <= 0 {
		rc.Timeout = caddy.Duration(defaultRevocationTimeout)
	}
	if rc.CacheDuration == 0 {
		rc.CacheDuration = caddy.Duration(defaultRevocationCacheTTL)
	}

	switch strings.ToLower(strings.TrimSpace(rc.FailurePolicy)) {
	case "", "fail_closed", "closed", "deny", "reject", "hard":
		rc.failOpen = false
	case "fail_open", "open", "allow", "permit", "soft":
		rc.failOpen = true
	default:
		return fmt.Errorf("invalid revocation failure_policy %q: valid values are 'fail_closed' and 'fail_open'", rc.FailurePolicy)
	}

	if rc.CRL == nil {
		rc.CRL = &CRLRevocationConfig{}
	}
	if rc.CRL.Enabled == nil {
		enabled := true
		rc.CRL.Enabled = &enabled
	}

	rc.httpClient = &http.Client{Timeout: time.Duration(rc.Timeout)}
	rc.cache = newRevocationCache(time.Duration(rc.CacheDuration))
	return nil
}

func (rc *RevocationConfig) crlEnabled() bool {
	return rc.CRL == nil || rc.CRL.Enabled == nil || *rc.CRL.Enabled
}

func (rc *RevocationConfig) ocspEnabled() bool {
	return rc.OCSP != nil && rc.OCSP.Enabled
}

func (rc *RevocationConfig) loggerOrNop() *zap.Logger {
	if rc != nil && rc.logger != nil {
		return rc.logger
	}
	return zap.NewNop()
}

func (rc *RevocationConfig) httpClientOrDefault() *http.Client {
	if rc != nil && rc.httpClient != nil {
		return rc.httpClient
	}
	return http.DefaultClient
}

// VerifyConnectionState is a tls.Config.VerifyConnection-style hook shared by
// the server-side client-auth path and the client-side upstream path. It is a
// no-op when rc is nil or disabled.
func (rc *RevocationConfig) VerifyConnectionState(cs tls.ConnectionState) error {
	if rc == nil || !rc.Enabled {
		return nil
	}
	leaf, chain := peerCertificateChain(cs)
	return rc.enforce(leaf, chain)
}

// VerifyClientCertificate implements ClientCertificateVerifier. It allows the
// checker to be used as the `tls.client_auth.verifier.revocation` module.
func (rc *RevocationConfig) VerifyClientCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if rc == nil {
		return nil
	}
	var chain []*x509.Certificate
	var leaf *x509.Certificate
	switch {
	case len(verifiedChains) > 0 && len(verifiedChains[0]) > 0:
		chain = verifiedChains[0]
		leaf = chain[0]
	case len(rawCerts) > 0:
		for _, raw := range rawCerts {
			cert, err := x509.ParseCertificate(raw)
			if err != nil {
				return fmt.Errorf("parsing peer certificate for revocation check: %w", err)
			}
			chain = append(chain, cert)
		}
		if len(chain) > 0 {
			leaf = chain[0]
		}
	}
	if leaf == nil {
		return nil
	}
	return rc.enforce(leaf, chain)
}

// enforce evaluates the certificate and applies the unknown-status policy,
// logging distinct status fields for revoked vs unavailable outcomes.
func (rc *RevocationConfig) enforce(leaf *x509.Certificate, chain []*x509.Certificate) error {
	result := rc.CheckCertificate(context.Background(), leaf, chain)
	logger := rc.loggerOrNop()

	switch result.Status {
	case RevocationRevoked:
		logger.Error("peer certificate is revoked",
			zap.String("revocation_status", string(RevocationRevoked)),
			zap.String("source", result.Source),
			zap.String("detail", result.Detail))
		return &RevocationError{
			Status: RevocationRevoked,
			Source: result.Source,
			Detail: result.Detail,
			Err:    result.Err,
		}

	case RevocationUnknown:
		if rc.failOpen {
			logger.Warn("revocation status unavailable; allowing connection because failure_policy is fail_open",
				zap.String("revocation_status", string(RevocationUnknown)),
				zap.String("detail", result.Detail),
				zap.Error(result.Err))
			return nil
		}
		logger.Error("revocation status unavailable; rejecting connection because failure_policy is fail_closed",
			zap.String("revocation_status", string(RevocationUnknown)),
			zap.String("detail", result.Detail),
			zap.Error(result.Err))
		return &RevocationError{
			Status: RevocationUnknown,
			Detail: result.Detail,
			Err:    result.Err,
		}

	case RevocationGood:
		logger.Debug("peer certificate revocation check passed",
			zap.String("revocation_status", string(RevocationGood)),
			zap.String("source", result.Source))

	default:
		logger.Debug("peer certificate revocation check returned unexpected status; allowing",
			zap.String("revocation_status", string(result.Status)))
	}
	return nil
}

// CheckCertificate determines the revocation status of leaf using chain
// (ordered leaf-first, as tls.ConnectionState.VerifiedChains is). It never
// returns a non-nil error through the function signature; inspect
// RevocationResult.Status and RevocationResult.Err.
func (rc *RevocationConfig) CheckCertificate(ctx context.Context, leaf *x509.Certificate, chain []*x509.Certificate) RevocationResult {
	if rc == nil {
		return RevocationResult{Status: RevocationGood, Source: "disabled"}
	}
	if leaf == nil {
		err := errors.New("no certificate presented")
		return RevocationResult{Status: RevocationUnknown, Err: err, Detail: err.Error()}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var problems []error

	// CRL is the primary mechanism.
	if rc.crlEnabled() {
		result := rc.checkCRLs(ctx, leaf, chain)
		if result.Status == RevocationGood || result.Status == RevocationRevoked {
			return result
		}
		if result.Err != nil {
			problems = append(problems, fmt.Errorf("crl: %w", result.Err))
		}
	}

	// OCSP is optional and serves as a fallback when CRL is inconclusive.
	if rc.ocspEnabled() {
		issuer := findIssuerCertificate(leaf, chain)
		result := rc.checkOCSP(ctx, leaf, issuer)
		if result.Status == RevocationGood || result.Status == RevocationRevoked {
			return result
		}
		if result.Err != nil {
			problems = append(problems, fmt.Errorf("ocsp: %w", result.Err))
		}
	}

	if len(problems) == 0 {
		return RevocationResult{
			Status: RevocationUnknown,
			Err:    errNoRevocationSource,
			Detail: errNoRevocationSource.Error(),
		}
	}
	joined := errors.Join(problems...)
	return RevocationResult{Status: RevocationUnknown, Err: joined, Detail: joined.Error()}
}

// checkCRLs consults every configured/distribution-point CRL. A CRL that is
// validly signed by the leaf's issuer and does not list the serial attests
// "good"; a listed serial attests "revoked".
func (rc *RevocationConfig) checkCRLs(ctx context.Context, leaf *x509.Certificate, chain []*x509.Certificate) RevocationResult {
	issuer := findIssuerCertificate(leaf, chain)
	if issuer == nil {
		err := errors.New("could not determine the issuing CA from the verified chain to authenticate the CRL")
		return RevocationResult{Status: RevocationUnknown, Err: err}
	}

	sources := rc.crlSources(leaf)
	if len(sources) == 0 {
		err := errors.New("no CRL URLs/files configured and certificate has no CRL distribution point")
		return RevocationResult{Status: RevocationUnknown, Err: err}
	}

	var loadErrs []error
	for _, source := range sources {
		crl, err := rc.loadCRL(ctx, source)
		if err != nil {
			loadErrs = append(loadErrs, fmt.Errorf("%s: %w", source, err))
			continue
		}
		if err := crl.list.CheckSignatureFrom(issuer); err != nil {
			// CheckSignatureFrom also enforces CA/key-usage constraints. Some
			// otherwise-valid issuing CA certificates omit the cRLSign bit;
			// if the CRL still verifies cryptographically against the trusted
			// issuer key, accept it. A forged CRL fails this same check.
			if sigErr := issuer.CheckSignature(crl.list.SignatureAlgorithm, crl.list.RawTBSRevocationList, crl.list.Signature); sigErr != nil {
				loadErrs = append(loadErrs, fmt.Errorf("%s: CRL not signed by certificate issuer: %w (strict check: %v)", source, sigErr, err))
				continue
			}
			rc.loggerOrNop().Debug("CRL issuer failed strict CRL-sign constraints but the signature is valid; accepting CRL",
				zap.String("source", source), zap.NamedError("constraint", err))
		}
		if !crl.list.NextUpdate.IsZero() && time.Now().After(crl.list.NextUpdate) {
			loadErrs = append(loadErrs, fmt.Errorf("%s: CRL is past its NextUpdate (%s)", source, crl.list.NextUpdate.Format(time.RFC3339)))
			continue
		}

		if _, revoked := crl.revoked[leaf.SerialNumber.String()]; revoked {
			return RevocationResult{Status: RevocationRevoked, Source: "crl", Detail: source}
		}
		return RevocationResult{Status: RevocationGood, Source: "crl", Detail: source}
	}

	return RevocationResult{Status: RevocationUnknown, Err: errors.Join(loadErrs...)}
}

func (rc *RevocationConfig) crlSources(leaf *x509.Certificate) []string {
	var sources []string
	seen := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		sources = append(sources, s)
	}
	if rc.CRL != nil {
		for _, u := range rc.CRL.URLs {
			add(u)
		}
		for _, f := range rc.CRL.Files {
			add(f)
		}
	}
	for _, dp := range leaf.CRLDistributionPoints {
		add(dp)
	}
	return sources
}

// cachedCRL is a parsed CRL plus an O(1) revoked-serial lookup set.
type cachedCRL struct {
	list    *x509.RevocationList
	revoked map[string]struct{}
}

func (rc *RevocationConfig) loadCRL(ctx context.Context, source string) (*cachedCRL, error) {
	if !isHTTPURL(source) {
		path := strings.TrimPrefix(source, "file://")
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return parseCachedCRL(data)
	}

	cacheKey := "crl:" + source
	if cached, ok := rc.cache.get(cacheKey); ok {
		if crl, ok := cached.(*cachedCRL); ok {
			return crl, nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := rc.httpClientOrDefault().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching CRL: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxRevocationResponseSize))
	if err != nil {
		return nil, err
	}
	crl, err := parseCachedCRL(data)
	if err != nil {
		return nil, err
	}
	var expires time.Time
	if crl.list != nil {
		expires = crl.list.NextUpdate
	}
	rc.cache.set(cacheKey, crl, expires)
	return crl, nil
}

func parseCachedCRL(data []byte) (*cachedCRL, error) {
	if block, _ := pem.Decode(data); block != nil {
		// PEM-encoded CRL (typically "X509 CRL"); use the decoded DER bytes.
		data = block.Bytes
	}
	list, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, fmt.Errorf("parsing CRL: %w", err)
	}
	crl := &cachedCRL{
		list:    list,
		revoked: make(map[string]struct{}, len(list.RevokedCertificateEntries)),
	}
	for _, entry := range list.RevokedCertificateEntries {
		crl.revoked[entry.SerialNumber.String()] = struct{}{}
	}
	if len(crl.revoked) == 0 {
		for _, revoked := range list.RevokedCertificates { //nolint:staticcheck // deprecated field is a fallback for older CRLs
			crl.revoked[revoked.SerialNumber.String()] = struct{}{}
		}
	}
	return crl, nil
}

// checkOCSP queries an OCSP responder.
func (rc *RevocationConfig) checkOCSP(ctx context.Context, leaf, issuer *x509.Certificate) RevocationResult {
	if issuer == nil {
		err := errors.New("could not determine the issuing CA to build the OCSP request")
		return RevocationResult{Status: RevocationUnknown, Err: err}
	}

	responderURL := ""
	if rc.OCSP != nil {
		responderURL = rc.OCSP.ResponderURL
	}
	if responderURL == "" && len(leaf.OCSPServer) > 0 {
		responderURL = leaf.OCSPServer[0]
	}
	if responderURL == "" {
		err := errors.New("no OCSP responder URL configured or embedded in certificate")
		return RevocationResult{Status: RevocationUnknown, Err: err}
	}

	cacheKey := "ocsp:" + responderURL + ":" + leaf.SerialNumber.String()
	if cached, ok := rc.cache.get(cacheKey); ok {
		if resp, ok := cached.(*ocsp.Response); ok {
			return ocspResult(resp, responderURL)
		}
	}

	requestBytes, err := ocsp.CreateRequest(leaf, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
	if err != nil {
		return RevocationResult{Status: RevocationUnknown, Err: fmt.Errorf("creating OCSP request: %w", err)}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, responderURL, bytes.NewReader(requestBytes))
	if err != nil {
		return RevocationResult{Status: RevocationUnknown, Err: err}
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	req.Header.Set("Accept", "application/ocsp-response")

	resp, err := rc.httpClientOrDefault().Do(req)
	if err != nil {
		return RevocationResult{Status: RevocationUnknown, Err: fmt.Errorf("contacting OCSP responder: %w", err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("responder returned HTTP status %d", resp.StatusCode)
		return RevocationResult{Status: RevocationUnknown, Err: err}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRevocationResponseSize))
	if err != nil {
		return RevocationResult{Status: RevocationUnknown, Err: err}
	}
	ocspResp, err := ocsp.ParseResponse(body, issuer)
	if err != nil {
		return RevocationResult{Status: RevocationUnknown, Err: fmt.Errorf("parsing OCSP response: %w", err)}
	}
	rc.cache.set(cacheKey, ocspResp, ocspResp.NextUpdate)
	return ocspResult(ocspResp, responderURL)
}

func ocspResult(resp *ocsp.Response, responderURL string) RevocationResult {
	switch resp.Status {
	case ocsp.Good:
		return RevocationResult{Status: RevocationGood, Source: "ocsp", Detail: responderURL}
	case ocsp.Revoked:
		return RevocationResult{Status: RevocationRevoked, Source: "ocsp", Detail: responderURL}
	default:
		err := fmt.Errorf("responder reported unknown status (%d)", resp.Status)
		return RevocationResult{Status: RevocationUnknown, Source: "ocsp", Detail: responderURL, Err: err}
	}
}

// peerCertificateChain extracts the leaf-first chain from a TLS connection
// state, preferring the stdlib-verified chains and falling back to the raw
// presented certificates.
func peerCertificateChain(cs tls.ConnectionState) (*x509.Certificate, []*x509.Certificate) {
	if len(cs.VerifiedChains) > 0 && len(cs.VerifiedChains[0]) > 0 {
		return cs.VerifiedChains[0][0], cs.VerifiedChains[0]
	}
	if len(cs.PeerCertificates) > 0 {
		return cs.PeerCertificates[0], cs.PeerCertificates
	}
	return nil, nil
}

// findIssuerCertificate returns the certificate in chain that signed leaf.
func findIssuerCertificate(leaf *x509.Certificate, chain []*x509.Certificate) *x509.Certificate {
	if leaf == nil {
		return nil
	}
	for _, candidate := range chain {
		if candidate == nil || candidate.Equal(leaf) {
			continue
		}
		if err := leaf.CheckSignatureFrom(candidate); err == nil {
			return candidate
		}
	}
	if err := leaf.CheckSignatureFrom(leaf); err == nil {
		return leaf
	}
	if len(chain) > 1 {
		return chain[1]
	}
	return nil
}

func isHTTPURL(source string) bool {
	u, err := url.Parse(source)
	if err != nil {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

// revocationCache is a small TTL cache whose entries also expire at the
// NextUpdate advertised by the cached response.
type revocationCache struct {
	ttl     time.Duration
	mu      sync.Mutex
	entries map[string]revocationCacheEntry
}

type revocationCacheEntry struct {
	value     any
	fetchedAt time.Time
	expiresAt time.Time
}

func newRevocationCache(ttl time.Duration) *revocationCache {
	if ttl < 0 {
		return nil // caching explicitly disabled
	}
	return &revocationCache{
		ttl:     ttl,
		entries: make(map[string]revocationCacheEntry),
	}
}

func (c *revocationCache) get(key string) (any, bool) {
	if c == nil || c.ttl < 0 {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	if c.ttl > 0 && time.Since(entry.fetchedAt) >= c.ttl {
		delete(c.entries, key)
		return nil, false
	}
	if !entry.expiresAt.IsZero() && time.Now().After(entry.expiresAt) {
		delete(c.entries, key)
		return nil, false
	}
	return entry.value, true
}

func (c *revocationCache) set(key string, value any, expiresAt time.Time) {
	if c == nil || c.ttl < 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = revocationCacheEntry{
		value:     value,
		fetchedAt: time.Now(),
		expiresAt: expiresAt,
	}
}

// parseEnabledToken parses common on/off boolean words used in Caddyfiles.
func parseEnabledToken(token string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(token)) {
	case "on", "true", "yes", "1", "enabled", "enable":
		return true, nil
	case "off", "false", "no", "0", "disabled", "disable":
		return false, nil
	default:
		return false, fmt.Errorf("expected on or off, got %q", token)
	}
}

// UnmarshalCaddyfile parses a revocation configuration block. It expects d to
// be positioned at the directive token via a fresh segment dispenser.
//
//	revocation {
//	    enabled [on|off]
//	    timeout <duration>
//	    cache_duration <duration>
//	    failure_policy <fail_closed|fail_open>
//	    on_unknown <deny|allow>
//	    crl_url  <url>...
//	    crl_file <path>...
//	    crl [on|off]
//	    crl {
//	        url  <url>...
//	        file <path>...
//	    }
//	    ocsp [on|off]
//	    ocsp {
//	        enabled [on|off]
//	        responder_url <url>
//	    }
//	    ocsp_responder_url <url>
//	}
func (rc *RevocationConfig) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume directive name

	if d.NextArg() {
		enabled, err := parseEnabledToken(d.Val())
		if err != nil {
			return d.Err(err.Error())
		}
		rc.Enabled = enabled
		if d.NextArg() {
			return d.ArgErr()
		}
	}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "enabled", "enable":
			if d.NextArg() {
				enabled, err := parseEnabledToken(d.Val())
				if err != nil {
					return d.Err(err.Error())
				}
				rc.Enabled = enabled
				if d.NextArg() {
					return d.ArgErr()
				}
			} else {
				rc.Enabled = true
			}

		case "disabled", "off":
			rc.Enabled = false

		case "timeout":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("bad timeout duration %q: %v", d.Val(), err)
			}
			rc.Timeout = caddy.Duration(dur)

		case "cache_duration", "cache_ttl", "cache":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("bad cache duration %q: %v", d.Val(), err)
			}
			rc.CacheDuration = caddy.Duration(dur)

		case "failure_policy", "policy":
			if !d.NextArg() {
				return d.ArgErr()
			}
			rc.FailurePolicy = d.Val()

		case "on_unknown":
			if !d.NextArg() {
				return d.ArgErr()
			}
			switch strings.ToLower(d.Val()) {
			case "deny", "reject", "fail_closed", "closed":
				rc.FailurePolicy = "fail_closed"
			case "allow", "permit", "fail_open", "open":
				rc.FailurePolicy = "fail_open"
			default:
				return d.Errf("invalid on_unknown value %q: use deny or allow", d.Val())
			}

		case "crl_url", "crl_urls":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			rc.ensureCRL().URLs = append(rc.CRL.URLs, args...)

		case "crl_file", "crl_files":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			rc.ensureCRL().Files = append(rc.CRL.Files, args...)

		case "crl":
			crlCfg := rc.ensureCRL()
			if d.NextArg() {
				enabled, err := parseEnabledToken(d.Val())
				if err != nil {
					return d.Err(err.Error())
				}
				crlCfg.Enabled = &enabled
				if d.NextArg() {
					return d.ArgErr()
				}
				continue
			}
			enabled := true
			crlCfg.Enabled = &enabled
			for inner := d.Nesting(); d.NextBlock(inner); {
				switch d.Val() {
				case "url", "urls":
					args := d.RemainingArgs()
					if len(args) == 0 {
						return d.ArgErr()
					}
					crlCfg.URLs = append(crlCfg.URLs, args...)
				case "file", "files":
					args := d.RemainingArgs()
					if len(args) == 0 {
						return d.ArgErr()
					}
					crlCfg.Files = append(crlCfg.Files, args...)
				case "enabled", "enable":
					if d.NextArg() {
						on, err := parseEnabledToken(d.Val())
						if err != nil {
							return d.Err(err.Error())
						}
						crlCfg.Enabled = &on
					} else {
						on := true
						crlCfg.Enabled = &on
					}
				case "disabled", "off":
					off := false
					crlCfg.Enabled = &off
				default:
					return d.Errf("unrecognized crl subdirective: %s", d.Val())
				}
			}

		case "ocsp":
			ocspCfg := rc.ensureOCSP()
			if d.NextArg() {
				enabled, err := parseEnabledToken(d.Val())
				if err != nil {
					return d.Err(err.Error())
				}
				ocspCfg.Enabled = enabled
				if d.NextArg() {
					return d.ArgErr()
				}
				continue
			}
			// a bare `ocsp` or `ocsp { ... }` enables OCSP
			ocspCfg.Enabled = true
			for inner := d.Nesting(); d.NextBlock(inner); {
				switch d.Val() {
				case "enabled", "enable":
					if d.NextArg() {
						on, err := parseEnabledToken(d.Val())
						if err != nil {
							return d.Err(err.Error())
						}
						ocspCfg.Enabled = on
					} else {
						ocspCfg.Enabled = true
					}
				case "disabled", "off":
					ocspCfg.Enabled = false
				case "responder_url", "url":
					if !d.NextArg() {
						return d.ArgErr()
					}
					ocspCfg.ResponderURL = d.Val()
				default:
					return d.Errf("unrecognized ocsp subdirective: %s", d.Val())
				}
			}

		case "ocsp_enabled":
			if !d.NextArg() {
				return d.ArgErr()
			}
			enabled, err := parseEnabledToken(d.Val())
			if err != nil {
				return d.Err(err.Error())
			}
			rc.ensureOCSP().Enabled = enabled

		case "ocsp_responder_url":
			if !d.NextArg() {
				return d.ArgErr()
			}
			ocspCfg := rc.ensureOCSP()
			ocspCfg.ResponderURL = d.Val()
			ocspCfg.Enabled = true

		default:
			return d.Errf("unrecognized revocation subdirective: %s", d.Val())
		}
	}
	return nil
}

func (rc *RevocationConfig) ensureCRL() *CRLRevocationConfig {
	if rc.CRL == nil {
		rc.CRL = &CRLRevocationConfig{}
	}
	return rc.CRL
}

func (rc *RevocationConfig) ensureOCSP() *OCSPRevocationConfig {
	if rc.OCSP == nil {
		rc.OCSP = &OCSPRevocationConfig{}
	}
	return rc.OCSP
}

// RevocationVerifier is the Caddy module ID
// `tls.client_auth.verifier.revocation`. It wraps RevocationConfig so
// revocation checking can be attached through the standard client-auth
// `verifier` extension point. Listing the verifier enables it.
type RevocationVerifier struct {
	RevocationConfig
}

// CaddyModule returns the Caddy module information.
func (RevocationVerifier) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.client_auth.verifier.revocation",
		New: func() caddy.Module { return new(RevocationVerifier) },
	}
}

// Provision ensures the verifier is active and initializes its configuration.
func (v *RevocationVerifier) Provision(ctx caddy.Context) error {
	v.Enabled = true
	return v.RevocationConfig.Provision(ctx)
}

// UnmarshalCaddyfile parses `verifier revocation { ... }`.
func (v *RevocationVerifier) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	v.Enabled = true
	return v.RevocationConfig.UnmarshalCaddyfile(d)
}

func init() {
	caddy.RegisterModule(RevocationVerifier{})
}

// Interface guards.
var (
	_ ClientCertificateVerifier = (*RevocationVerifier)(nil)
	_ caddy.Provisioner         = (*RevocationVerifier)(nil)
	_ caddyfile.Unmarshaler     = (*RevocationVerifier)(nil)
	_ caddyfile.Unmarshaler     = (*RevocationConfig)(nil)
)
