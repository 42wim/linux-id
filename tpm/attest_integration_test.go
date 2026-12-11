//go:build linux

package tpm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"os"
	"testing"

	tpm2 "github.com/google/go-tpm/tpm2"
)

// TestAttestIntegration exercises the real TPM path. It is skipped unless a
// machine with /dev/tpmrm0 and an akcli-enrolled AIK is available:
//
//	LINUX_ID_TPM_TEST=1 \
//	LINUX_ID_AIK_FILE=/path/to/xxxx.aik \
//	LINUX_ID_AK_CHAIN=/path/to/aik-chain.pem \
//	go test ./tpm -run TestAttestIntegration -v
func TestAttestIntegration(t *testing.T) {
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

	tpmDev, err := New(device)
	if err != nil {
		t.Fatalf("open TPM: %s", err)
	}
	info, err := tpmDev.LoadAK(aikFile, os.Getenv("LINUX_ID_AK_CHAIN"))
	if err != nil {
		t.Fatalf("load AIK: %s", err)
	}
	t.Logf("AIK: alg=%d aaguid=%x x5c=%d", info.Alg, info.AAGUID, info.ChainLen)

	app := sha256.Sum256([]byte("attest.integration"))
	keyHandle, x, y, err := tpmDev.RegisterKey(app[:])
	if err != nil {
		t.Fatalf("register credential key: %s", err)
	}

	// The credential key must still sign after its pubArea scheme is NULL.
	signDigest := sha256.Sum256([]byte("credential-sign-test"))
	signature, err := tpmDev.SignASN1(keyHandle, app[:], signDigest[:])
	if err != nil {
		t.Fatalf("SignASN1 with NULL-scheme credential key: %s", err)
	}
	credPub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !ecdsa.VerifyASN1(credPub, signDigest[:], signature) {
		t.Errorf("credential signature does not verify")
	}

	authData := make([]byte, 37)
	copy(authData, app[:])
	authData[32] = 0x41
	clientDataHash := sha256.Sum256([]byte("client-data"))
	att, err := tpmDev.Attest(keyHandle, app[:], authData, clientDataHash[:])
	if err != nil {
		t.Fatalf("Attest: %s", err)
	}
	if att.Ver != "2.0" {
		t.Errorf("ver = %q, want 2.0", att.Ver)
	}
	if att.Alg != info.Alg {
		t.Errorf("alg = %d, want %d", att.Alg, info.Alg)
	}
	if len(att.X5c) == 0 {
		t.Fatalf("x5c is empty")
	}

	var hash crypto.Hash
	switch att.Alg {
	case -65535:
		hash = crypto.SHA1
	case -257, -7:
		hash = crypto.SHA256
	default:
		t.Fatalf("unsupported attestation alg %d", att.Alg)
	}

	h := hash.New()
	h.Write(authData)
	h.Write(clientDataHash[:])
	wantExtra := h.Sum(nil)

	ci, err := tpm2.Unmarshal[tpm2.TPMSAttest](att.CertInfo)
	if err != nil {
		t.Fatalf("parse certInfo: %s", err)
	}
	if !bytes.Equal(ci.ExtraData.Buffer, wantExtra) {
		t.Errorf("certInfo.extraData = %x, want %x", ci.ExtraData.Buffer, wantExtra)
	}
	certify, err := ci.Attested.Certify()
	if err != nil {
		t.Fatalf("certInfo is not TPMS_CERTIFY_INFO: %s", err)
	}

	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](att.PubArea)
	if err != nil {
		t.Fatalf("parse pubArea: %s", err)
	}
	eccDetail, err := pub.Parameters.ECCDetail()
	if err != nil {
		t.Fatalf("pubArea ECC parameters: %s", err)
	}
	if eccDetail.Scheme.Scheme != tpm2.TPMAlgNull {
		t.Errorf("pubArea ECC scheme = %#x, want TPM_ALG_NULL", eccDetail.Scheme.Scheme)
	}
	name, err := tpm2.ObjectName(pub)
	if err != nil {
		t.Fatalf("pubArea name: %s", err)
	}
	if !bytes.Equal(certify.Name.Buffer, name.Buffer) {
		t.Errorf("certInfo.attested.name does not match Name(pubArea)")
	}

	eccPoint, err := pub.Unique.ECC()
	if err != nil {
		t.Fatalf("pubArea is not ECC: %s", err)
	}
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	x.FillBytes(xBytes)
	y.FillBytes(yBytes)
	if !bytes.Equal(eccPoint.X.Buffer, xBytes) || !bytes.Equal(eccPoint.Y.Buffer, yBytes) {
		t.Errorf("pubArea does not match the registered credential public key")
	}

	cert, err := x509.ParseCertificate(att.X5c[0])
	if err != nil {
		t.Fatalf("parse AIK cert: %s", err)
	}
	tbsHash := hash.New()
	tbsHash.Write(att.CertInfo)
	digest := tbsHash.Sum(nil)

	sig, err := tpm2.Unmarshal[tpm2.TPMTSignature](att.Sig)
	if err != nil {
		t.Fatalf("parse signature: %s", err)
	}
	switch att.Alg {
	case -65535, -257:
		certRSA, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			t.Fatalf("AIK certificate key is not RSA")
		}
		rsassa, err := sig.Signature.RSASSA()
		if err != nil {
			t.Fatalf("signature is not RSASSA: %s", err)
		}
		if err := rsa.VerifyPKCS1v15(certRSA, hash, digest, rsassa.Sig.Buffer); err != nil {
			t.Errorf("signature over certInfo does not verify: %s", err)
		}
	case -7:
		certECC, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			t.Fatalf("AIK certificate key is not ECDSA")
		}
		ecdsaSig, err := sig.Signature.ECDSA()
		if err != nil {
			t.Fatalf("signature is not ECDSA: %s", err)
		}
		r := new(big.Int).SetBytes(ecdsaSig.SignatureR.Buffer)
		s := new(big.Int).SetBytes(ecdsaSig.SignatureS.Buffer)
		if !ecdsa.Verify(certECC, digest, r, s) {
			t.Errorf("signature over certInfo does not verify")
		}
	}

	t.Logf("attestation OK: alg=%d x5c=%d certInfo=%d pubArea=%d sig=%d",
		att.Alg, len(att.X5c), len(att.CertInfo), len(att.PubArea), len(att.Sig))
}
