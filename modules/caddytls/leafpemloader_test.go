package caddytls

import (
	"context"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

func TestLeafPEMLoader(t *testing.T) {
	pemFileBytes, err := os.ReadFile("../../caddytest/leafcert.pem")
	if err != nil {
		t.Fatalf("Unable to read the example certificate from the file: %v", err)
	}

	pl := LeafPEMLoader{Certificates: []string{string(pemFileBytes)}}
	pl.Provision(caddy.Context{Context: context.Background()})

	out, err := pl.LoadLeafCertificates()
	if err != nil {
		t.Errorf("Leaf certs pem loading test failed: %v", err)
	}
	if len(out) != 1 {
		t.Errorf("Error loading leaf cert in memory struct")
		return
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: out[0].Raw})

	// Remove /r because windows.
	pemFileString := strings.ReplaceAll(string(pemFileBytes), "\r\n", "\n")

	if string(pemBytes) != pemFileString {
		t.Errorf("Leaf Certificate Folder Loader: Failed to load the correct certificate")
	}
}
