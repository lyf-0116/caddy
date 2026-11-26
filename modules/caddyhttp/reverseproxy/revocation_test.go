package reverseproxy

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func rpRevCA(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "rp revocation test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func rpRevLeaf(t *testing.T, ca tls.Certificate, eku x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Leaf, &key.PublicKey, ca.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func rpRevCRLFile(t *testing.T, ca tls.Certificate, serials ...*big.Int) string {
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
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.Leaf, ca.PrivateKey.(crypto.Signer))
	if err != nil {
		t.Fatalf("creating CRL: %v", err)
	}
	path := filepath.Join(t.TempDir(), "upstream.crl")
	if err := os.WriteFile(path, der, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestUpstreamTLSRevocationConnection verifies the revocation wiring on the
// upstream TLS path through real HTTPS requests and the VerifyConnection hook.
func TestUpstreamTLSRevocationConnection(t *testing.T) {
	ca := rpRevCA(t)
	serverCert := rpRevLeaf(t, ca, x509.ExtKeyUsageServerAuth)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}}
	srv.StartTLS()
	defer srv.Close()

	emptyCRL := rpRevCRLFile(t, ca)
	revokedCRL := rpRevCRLFile(t, ca, serverCert.Leaf.SerialNumber)
	missingCRL := filepath.Join(t.TempDir(), "missing.crl")
	caDERB64 := base64.StdEncoding.EncodeToString(ca.Leaf.Raw)

	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()

	for _, tc := range []struct {
		name         string
		crl          string
		policy       string
		wantAllow    bool
		wantSentinel error
	}{
		{name: "good server cert", crl: emptyCRL, policy: "fail_closed", wantAllow: true},
		{name: "revoked server cert", crl: revokedCRL, policy: "fail_closed", wantAllow: false, wantSentinel: caddytls.ErrCertificateRevoked},
		{name: "unavailable fail closed", crl: missingCRL, policy: "fail_closed", wantAllow: false, wantSentinel: caddytls.ErrRevocationUnavailable},
		{name: "unavailable fail open", crl: missingCRL, policy: "fail_open", wantAllow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tlsCfg := &TLSConfig{
				ServerName: "localhost",
				RootCAPool: []string{caDERB64},
				Revocation: &caddytls.RevocationConfig{
					Enabled:       true,
					FailurePolicy: tc.policy,
					CRL:           &caddytls.CRLRevocationConfig{Files: []string{tc.crl}},
				},
			}
			clientTLS, err := tlsCfg.MakeTLSClientConfig(caddyCtx)
			if err != nil {
				t.Fatalf("MakeTLSClientConfig: %v", err)
			}
			if clientTLS.VerifyConnection == nil {
				t.Fatal("expected VerifyConnection hook to be installed")
			}

			// direct hook assertion: distinct revoked vs unavailable outcomes
			state := tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{serverCert.Leaf, ca.Leaf},
				VerifiedChains:   [][]*x509.Certificate{{serverCert.Leaf, ca.Leaf}},
			}
			hookErr := clientTLS.VerifyConnection(state)
			if tc.wantSentinel != nil {
				if !errors.Is(hookErr, tc.wantSentinel) {
					t.Fatalf("hook error %v does not match sentinel %v", hookErr, tc.wantSentinel)
				}
			} else if hookErr != nil {
				t.Fatalf("unexpected hook error: %v", hookErr)
			}

			// real upstream HTTPS request
			tr := &http.Transport{TLSClientConfig: clientTLS}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr}
			resp, err := client.Get(srv.URL)
			if resp != nil {
				defer resp.Body.Close()
			}
			if tc.wantAllow {
				if err != nil {
					t.Fatalf("expected upstream connection to succeed, got %v", err)
				}
				body, _ := io.ReadAll(resp.Body)
				if string(body) != "upstream-ok" {
					t.Fatalf("unexpected body %q", body)
				}
			} else if err == nil {
				t.Fatal("expected upstream connection to fail, but request succeeded")
			}
		})
	}
}

func TestTransportCaddyfileTLSRevocation(t *testing.T) {
	h := &HTTPTransport{}
	d := caddyfile.NewTestDispenser(`http {
		tls_revocation {
			failure_policy fail_open
			crl_url http://crl.example.test/upstream.crl
			ocsp on
		}
	}`)
	if err := h.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.TLS == nil || h.TLS.Revocation == nil {
		t.Fatal("expected tls.revocation to be parsed")
	}
	rc := h.TLS.Revocation
	if !rc.Enabled {
		t.Error("expected tls_revocation to enable revocation")
	}
	if rc.FailurePolicy != "fail_open" {
		t.Errorf("failure_policy = %q", rc.FailurePolicy)
	}
	if rc.CRL == nil || len(rc.CRL.URLs) != 1 || rc.CRL.URLs[0] != "http://crl.example.test/upstream.crl" {
		t.Errorf("unexpected crl urls: %#v", rc.CRL)
	}
	if rc.OCSP == nil || !rc.OCSP.Enabled {
		t.Error("expected ocsp enabled")
	}
}
