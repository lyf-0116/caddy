package caddytls

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"go.uber.org/zap"
	"golang.org/x/crypto/ocsp"
)

// makeRevocationListDER creates a CRL issued by ca listing the given serials.
func makeRevocationListDER(t *testing.T, ca tls.Certificate, serials ...*big.Int) []byte {
	t.Helper()
	now := time.Now()
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(time.Now().UnixNano()),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(24 * time.Hour),
	}
	for _, serial := range serials {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: now.Add(-time.Minute),
		})
	}
	signer, ok := ca.PrivateKey.(crypto.Signer)
	if !ok {
		t.Fatal("CA private key is not a crypto.Signer")
	}
	// CreateRevocationList requires the issuer to assert CRLSign; the
	// shared issueTestCert CA helper only sets CertSign, so ensure the bit
	// is present on the in-memory certificate before signing the CRL.
	ca.Leaf.KeyUsage |= x509.KeyUsageCRLSign
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.Leaf, signer)
	if err != nil {
		t.Fatalf("creating CRL: %v", err)
	}
	return der
}

func writeCRLFile(t *testing.T, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "crl.pem")
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatalf("writing CRL: %v", err)
	}
	return path
}

func newCRLHTTPServer(t *testing.T, der []byte) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(der)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func provisionTestRevocation(t *testing.T, rc *RevocationConfig) *RevocationConfig {
	t.Helper()
	if err := rc.setup(zap.NewNop()); err != nil {
		t.Fatalf("setting up revocation config: %v", err)
	}
	return rc
}

func revChain(ca tls.Certificate, leaf tls.Certificate) []*x509.Certificate {
	return []*x509.Certificate{leaf.Leaf, ca.Leaf}
}

func TestRevocationCRLGoodAndRevoked(t *testing.T) {
	ca := issueTestCert(t, nil, 0)
	good := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)
	revoked := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)

	emptyCRL := writeCRLFile(t, makeRevocationListDER(t, ca))
	revokedCRL := writeCRLFile(t, makeRevocationListDER(t, ca, revoked.Leaf.SerialNumber))

	ctx := context.Background()

	// a cert absent from a valid CRL is good
	rc := provisionTestRevocation(t, &RevocationConfig{
		Enabled:       true,
		FailurePolicy: "fail_closed",
		CRL:           &CRLRevocationConfig{Files: []string{revokedCRL}},
	})
	if res := rc.CheckCertificate(ctx, good.Leaf, revChain(ca, good)); res.Status != RevocationGood {
		t.Fatalf("expected good for unlisted cert, got %q: %v", res.Status, res.Err)
	}

	// the listed cert is revoked and the error matches the revoked sentinel
	res := rc.CheckCertificate(ctx, revoked.Leaf, revChain(ca, revoked))
	if res.Status != RevocationRevoked {
		t.Fatalf("expected revoked, got %q: %v", res.Status, res.Err)
	}
	if res.Source != "crl" {
		t.Errorf("expected source crl, got %q", res.Source)
	}
	err := rc.enforce(revoked.Leaf, revChain(ca, revoked))
	if !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("expected error wrapping ErrCertificateRevoked, got %v", err)
	}
	if errors.Is(err, ErrRevocationUnavailable) {
		t.Fatalf("revocation must not be reported as unavailable: %v", err)
	}

	// the revoked cert is fine against an empty CRL, proving serial matching
	emptyRC := provisionTestRevocation(t, &RevocationConfig{
		Enabled: true,
		CRL:     &CRLRevocationConfig{Files: []string{emptyCRL}},
	})
	if res := emptyRC.CheckCertificate(ctx, revoked.Leaf, revChain(ca, revoked)); res.Status != RevocationGood {
		t.Fatalf("expected revoked cert to be good against empty CRL, got %q: %v", res.Status, res.Err)
	}
}

func TestRevocationUnavailableDistinguishesPolicy(t *testing.T) {
	ca := issueTestCert(t, nil, 0)
	leaf := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)
	missing := filepath.Join(t.TempDir(), "missing.crl")
	chain := revChain(ca, leaf)

	// fail closed: unknown result + unavailable error, never "revoked"
	closed := provisionTestRevocation(t, &RevocationConfig{
		Enabled:       true,
		FailurePolicy: "fail_closed",
		CRL:           &CRLRevocationConfig{Files: []string{missing}},
	})
	res := closed.CheckCertificate(context.Background(), leaf.Leaf, chain)
	if res.Status != RevocationUnknown {
		t.Fatalf("expected unknown status, got %q", res.Status)
	}
	err := closed.enforce(leaf.Leaf, chain)
	if err == nil {
		t.Fatal("fail_closed policy should reject unavailable status")
	}
	if !errors.Is(err, ErrRevocationUnavailable) {
		t.Fatalf("expected ErrRevocationUnavailable, got %v", err)
	}
	if errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("unavailable must not be conflated with revoked: %v", err)
	}

	// fail open: the raw result is still unknown (reported distinctly), but
	// enforcement allows the connection
	open := provisionTestRevocation(t, &RevocationConfig{
		Enabled:       true,
		FailurePolicy: "fail_open",
		CRL:           &CRLRevocationConfig{Files: []string{missing}},
	})
	if res := open.CheckCertificate(context.Background(), leaf.Leaf, chain); res.Status != RevocationUnknown {
		t.Fatalf("fail_open must still observe unknown status for reporting, got %q", res.Status)
	}
	if err := open.enforce(leaf.Leaf, chain); err != nil {
		t.Fatalf("fail_open policy should allow unavailable status, got %v", err)
	}

	// a confirmed revocation is rejected even under fail_open
	revokedCRL := writeCRLFile(t, makeRevocationListDER(t, ca, leaf.Leaf.SerialNumber))
	openRevoked := provisionTestRevocation(t, &RevocationConfig{
		Enabled:       true,
		FailurePolicy: "fail_open",
		CRL:           &CRLRevocationConfig{Files: []string{revokedCRL}},
	})
	if err := openRevoked.enforce(leaf.Leaf, chain); !errors.Is(err, ErrCertificateRevoked) {
		t.Fatalf("fail_open must still reject confirmed revocation, got %v", err)
	}
}

func TestRevocationCRLHTTPCaching(t *testing.T) {
	ca := issueTestCert(t, nil, 0)
	leaf := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)
	srv, hits := newCRLHTTPServer(t, makeRevocationListDER(t, ca))
	chain := revChain(ca, leaf)

	cached := provisionTestRevocation(t, &RevocationConfig{
		Enabled:       true,
		CacheDuration: caddy.Duration(time.Hour),
		CRL:           &CRLRevocationConfig{URLs: []string{srv.URL}},
	})
	for i := 0; i < 3; i++ {
		if res := cached.CheckCertificate(context.Background(), leaf.Leaf, chain); res.Status != RevocationGood {
			t.Fatalf("check %d: expected good, got %q: %v", i, res.Status, res.Err)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected exactly one CRL fetch due to cache, got %d", got)
	}

	uncached := provisionTestRevocation(t, &RevocationConfig{
		Enabled:       true,
		CacheDuration: -1,
		CRL:           &CRLRevocationConfig{URLs: []string{srv.URL}},
	})
	for i := 0; i < 2; i++ {
		if res := uncached.CheckCertificate(context.Background(), leaf.Leaf, chain); res.Status != RevocationGood {
			t.Fatalf("uncached check %d: expected good, got %q: %v", i, res.Status, res.Err)
		}
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("expected two more fetches with cache disabled (total 3), got %d", got)
	}
}

func TestRevocationOCSPGoodAndRevoked(t *testing.T) {
	ca := issueTestCert(t, nil, 0)
	leaf := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)
	chain := revChain(ca, leaf)

	for _, tc := range []struct {
		name   string
		status int
		want   RevocationStatus
	}{
		{name: "good", status: ocsp.Good, want: RevocationGood},
		{name: "revoked", status: ocsp.Revoked, want: RevocationRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			ocspDER, err := ocsp.CreateResponse(ca.Leaf, ca.Leaf, ocsp.Response{
				Status:       tc.status,
				SerialNumber: leaf.Leaf.SerialNumber,
				ThisUpdate:   now.Add(-time.Minute),
				NextUpdate:   now.Add(time.Hour),
			}, ca.PrivateKey.(crypto.Signer))
			if err != nil {
				t.Fatalf("creating OCSP response: %v", err)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/ocsp-response")
				_, _ = w.Write(ocspDER)
			}))
			defer srv.Close()

			crlOff := false
			rc := provisionTestRevocation(t, &RevocationConfig{
				Enabled: true,
				CRL:     &CRLRevocationConfig{Enabled: &crlOff},
				OCSP:    &OCSPRevocationConfig{Enabled: true, ResponderURL: srv.URL},
			})
			res := rc.CheckCertificate(context.Background(), leaf.Leaf, chain)
			if res.Status != tc.want {
				t.Fatalf("expected %q, got %q: %v", tc.want, res.Status, res.Err)
			}
			if res.Source != "ocsp" {
				t.Errorf("expected source ocsp, got %q", res.Source)
			}
		})
	}
}

func TestRevocationCRLAcceptsIssuerWithoutCRLSignBit(t *testing.T) {
	ca := issueTestCert(t, nil, 0)
	leaf := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)
	crlPath := writeCRLFile(t, makeRevocationListDER(t, ca))

	// simulate a real-world CA certificate whose keyUsage omits cRLSign
	issuer := *ca.Leaf
	issuer.KeyUsage = x509.KeyUsageCertSign

	rc := provisionTestRevocation(t, &RevocationConfig{
		Enabled: true,
		CRL:     &CRLRevocationConfig{Files: []string{crlPath}},
	})
	res := rc.CheckCertificate(context.Background(), leaf.Leaf, []*x509.Certificate{leaf.Leaf, &issuer})
	if res.Status != RevocationGood {
		t.Fatalf("expected cryptographically-valid CRL to be accepted despite missing cRLSign bit, got %q: %v", res.Status, res.Err)
	}
}

func TestRevocationConfigCaddyfile(t *testing.T) {
	rc := &RevocationConfig{Enabled: true}
	d := caddyfile.NewTestDispenser(`revocation {
		timeout 7s
		cache_duration 2h
		failure_policy fail_open
		crl_url http://crl.example.test/ca.crl
		crl_file /etc/caddy/ca.crl
		ocsp on
	}`)
	if err := rc.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rc.Timeout != caddy.Duration(7*time.Second) {
		t.Errorf("timeout = %v, want 7s", rc.Timeout)
	}
	if rc.CacheDuration != caddy.Duration(2*time.Hour) {
		t.Errorf("cache_duration = %v, want 2h", rc.CacheDuration)
	}
	if rc.FailurePolicy != "fail_open" {
		t.Errorf("failure_policy = %q", rc.FailurePolicy)
	}
	if rc.CRL == nil || len(rc.CRL.URLs) != 1 || rc.CRL.URLs[0] != "http://crl.example.test/ca.crl" {
		t.Errorf("unexpected CRL urls: %#v", rc.CRL)
	}
	if rc.CRL == nil || len(rc.CRL.Files) != 1 || rc.CRL.Files[0] != "/etc/caddy/ca.crl" {
		t.Errorf("unexpected CRL files: %#v", rc.CRL)
	}
	if rc.OCSP == nil || !rc.OCSP.Enabled {
		t.Errorf("expected OCSP enabled, got %#v", rc.OCSP)
	}
}

func TestClientAuthCaddyfileRevocationBlock(t *testing.T) {
	ca := &ClientAuthentication{}
	d := caddyfile.NewTestDispenser(`client_auth {
		mode require_and_verify
		revocation {
			failure_policy fail_open
			crl_file /etc/caddy/clients.crl
		}
	}`)
	if err := ca.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ca.Mode != "require_and_verify" {
		t.Errorf("mode = %q", ca.Mode)
	}
	if ca.Revocation == nil {
		t.Fatal("expected revocation config to be parsed")
	}
	if !ca.Revocation.Enabled {
		t.Error("expected revocation to be enabled by the block")
	}
	if ca.Revocation.FailurePolicy != "fail_open" {
		t.Errorf("failure_policy = %q", ca.Revocation.FailurePolicy)
	}
	if len(ca.Revocation.CRL.Files) != 1 || ca.Revocation.CRL.Files[0] != "/etc/caddy/clients.crl" {
		t.Errorf("unexpected crl files: %#v", ca.Revocation.CRL)
	}
}

func TestClientAuthRevocationHandshake(t *testing.T) {
	ca := issueTestCert(t, nil, 0)
	serverCert := issueTestCert(t, &ca, x509.ExtKeyUsageServerAuth)
	goodClient := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)
	revokedClient := issueTestCert(t, &ca, x509.ExtKeyUsageClientAuth)

	pool := x509.NewCertPool()
	pool.AddCert(ca.Leaf)

	emptyCRL := writeCRLFile(t, makeRevocationListDER(t, ca))
	revokedCRL := writeCRLFile(t, makeRevocationListDER(t, ca, revokedClient.Leaf.SerialNumber))
	missingCRL := filepath.Join(t.TempDir(), "missing.crl")

	for _, tc := range []struct {
		name    string
		client  tls.Certificate
		crl     string
		policy  string
		wantErr bool
	}{
		{name: "good cert with crl", client: goodClient, crl: emptyCRL, policy: "fail_closed", wantErr: false},
		{name: "revoked cert", client: revokedClient, crl: revokedCRL, policy: "fail_closed", wantErr: true},
		{name: "revoked cert absent from crl", client: revokedClient, crl: emptyCRL, policy: "fail_closed", wantErr: false},
		{name: "unavailable fail closed", client: goodClient, crl: missingCRL, policy: "fail_closed", wantErr: true},
		{name: "unavailable fail open", client: goodClient, crl: missingCRL, policy: "fail_open", wantErr: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := provisionTestRevocation(t, &RevocationConfig{
				Enabled:       true,
				FailurePolicy: tc.policy,
				CRL:           &CRLRevocationConfig{Files: []string{tc.crl}},
			})
			clientauth := &ClientAuthentication{
				Mode:       "require_and_verify",
				ca:         InlineCAPool{pool: pool},
				Revocation: rc,
			}
			serverConfig := &tls.Config{Certificates: []tls.Certificate{serverCert}}
			if err := clientauth.ConfigureTLSConfig(serverConfig); err != nil {
				t.Fatalf("configuring TLS: %v", err)
			}
			clientConfig := &tls.Config{
				InsecureSkipVerify: true,
				Certificates:       []tls.Certificate{tc.client},
			}
			err := serverHandshake(t, serverConfig, clientConfig)
			if tc.wantErr && err == nil {
				t.Fatal("expected handshake error but got none")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected handshake error: %v", err)
			}
		})
	}
}

// TestRevocationVerifierModuleRegistered guards the module ID and interface.
func TestRevocationVerifierModuleRegistered(t *testing.T) {
	mod, err := caddy.GetModule("tls.client_auth.verifier.revocation")
	if err != nil {
		t.Fatalf("revocation verifier module not registered: %v", err)
	}
	v, ok := mod.New().(ClientCertificateVerifier)
	if !ok {
		t.Fatalf("new module is %T, not a ClientCertificateVerifier", mod.New())
	}
	var _ = v
}
