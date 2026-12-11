//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
	"github.com/matejsmycka/linux-id/ctap2"
	"github.com/matejsmycka/linux-id/fidohid"
	"github.com/matejsmycka/linux-id/tpm"
)

// TestMakeCredentialTPMAttestationIntegration exercises MakeCredential through
// the real TPM and the Microsoft-issued AIK. It is skipped unless configured:
//
//	LINUX_ID_TPM_TEST=1 \
//	LINUX_ID_AIK_FILE=/path/to/xxxx.aik \
//	LINUX_ID_AK_CHAIN=/path/to/aik-chain.pem \
//	go test . -run TestMakeCredentialTPMAttestationIntegration -v
func TestMakeCredentialTPMAttestationIntegration(t *testing.T) {
	if os.Getenv("LINUX_ID_TPM_TEST") == "" {
		t.Skip("set LINUX_ID_TPM_TEST=1 (plus LINUX_ID_AIK_FILE and LINUX_ID_AK_CHAIN) to run")
	}
	aikFile := os.Getenv("LINUX_ID_AIK_FILE")
	if aikFile == "" {
		t.Fatal("LINUX_ID_AIK_FILE is not set")
	}
	device := os.Getenv("LINUX_ID_TPM_DEVICE")
	if device == "" {
		device = "/dev/tpmrm0"
	}

	tpmDev, err := tpm.New(device)
	if err != nil {
		t.Fatalf("open TPM: %s", err)
	}
	info, err := tpmDev.LoadAK(aikFile, os.Getenv("LINUX_ID_AK_CHAIN"))
	if err != nil {
		t.Fatalf("load AIK: %s", err)
	}

	s := newTestServer(t, &fakeVerifier{nextResult: VerifyResult{OK: true}}, &fakePinentry{})
	s.signer = tpmDev
	s.attester = tpmDev
	if len(info.AAGUID) == 16 {
		copy(s.aaguid[:], info.AAGUID)
	} else {
		s.aaguid = windowsHelloHardwareAAGUID
	}

	resp := &fakeResponder{}
	payload := makeMakeCredCBOR(t, "attest.integration", "Attest Integration", "user", false, false)
	s.handleMakeCredential(context.Background(), resp, fidohid.AuthEvent{}, payload)
	if got := resp.lastCtap2().status; got != ctap2.StatusOK {
		t.Fatalf("MakeCredential status = 0x%02x", got)
	}

	var top map[int]cbor.RawMessage
	if err := cbor.Unmarshal(resp.lastCtap2().data, &top); err != nil {
		t.Fatalf("decode response: %s", err)
	}
	var format string
	cbor.Unmarshal(top[1], &format)
	if format != "tpm" {
		t.Fatalf("fmt = %q, want tpm", format)
	}

	var att map[string]cbor.RawMessage
	if err := cbor.Unmarshal(top[3], &att); err != nil {
		t.Fatalf("decode attStmt: %s", err)
	}
	for _, k := range []string{"ver", "alg", "x5c", "sig", "certInfo", "pubArea"} {
		if len(att[k]) == 0 {
			t.Errorf("attStmt missing %q", k)
		}
	}
	var x5c [][]byte
	cbor.Unmarshal(att["x5c"], &x5c)
	if len(x5c) < 2 {
		t.Errorf("x5c has %d certificates, want at least leaf + issuer", len(x5c))
	}
	var alg int
	cbor.Unmarshal(att["alg"], &alg)
	if alg != info.Alg {
		t.Errorf("attStmt alg = %d, want %d", alg, info.Alg)
	}

	var authData []byte
	cbor.Unmarshal(top[2], &authData)
	if len(authData) < 53 {
		t.Fatalf("authData too short: %d", len(authData))
	}
	if !bytes.Equal(authData[37:53], s.aaguid[:]) {
		t.Errorf("authData AAGUID = %x, want %x", authData[37:53], s.aaguid)
	}
	t.Logf("MakeCredential tpm attestation OK: alg=%d x5c=%d certInfo=%d pubArea=%d sig=%d",
		alg, len(x5c), len(att["certInfo"]), len(att["pubArea"]), len(att["sig"]))
}
