package tpm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	tpm2 "github.com/google/go-tpm/tpm2"
)

func testCertTemplate(cn string, isCA bool) *x509.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetInt64(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	return tmpl
}

func testCert(t *testing.T, tmpl, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent = tmpl
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create cert %q: %s", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert %q: %s", tmpl.Subject.CommonName, err)
	}
	return cert, key
}

func testAIKCert(t *testing.T, mutate func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetInt64(time.Now().UnixNano()),
		Subject:               pkix.Name{},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidAIKCertificate},
		DNSNames:              []string{"test.example"},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	cert, _ := testCert(t, tmpl, nil, nil)
	return cert
}

func TestValidateAIKCert(t *testing.T) {
	if err := validateAIKCert(testAIKCert(t, nil)); err != nil {
		t.Fatalf("valid AIK cert rejected: %s", err)
	}

	cases := []struct {
		name   string
		mutate func(*x509.Certificate)
	}{
		{"subject not empty", func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "nope"} }},
		{"missing AIK EKU", func(c *x509.Certificate) { c.UnknownExtKeyUsage = nil }},
		{"CA true", func(c *x509.Certificate) { c.IsCA = true }},
		{"expired", func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(-2 * time.Hour)
			c.NotAfter = time.Now().Add(-time.Hour)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := testAIKCert(t, tc.mutate)
			if err := validateAIKCert(cert); err == nil {
				t.Fatalf("invalid AIK cert accepted")
			}
		})
	}
}

func TestCertAAGUID(t *testing.T) {
	aaguid := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	cert := testAIKCert(t, func(c *x509.Certificate) {
		der, err := asn1.Marshal(aaguid)
		if err != nil {
			t.Fatal(err)
		}
		c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: oidFidoAAGUID, Value: der})
	})
	if got := certAAGUID(cert); !bytes.Equal(got, aaguid) {
		t.Errorf("certAAGUID = %x, want %x", got, aaguid)
	}

	rawCert := testAIKCert(t, func(c *x509.Certificate) {
		c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: oidFidoAAGUID, Value: aaguid})
	})
	if got := certAAGUID(rawCert); !bytes.Equal(got, aaguid) {
		t.Errorf("raw certAAGUID = %x, want %x", got, aaguid)
	}

	if got := certAAGUID(testAIKCert(t, nil)); got != nil {
		t.Errorf("certAAGUID without extension = %x, want nil", got)
	}
}

func TestBuildAIKChain(t *testing.T) {
	rootTmpl := testCertTemplate("root", true)
	root, rootKey := testCert(t, rootTmpl, nil, nil)

	interTmpl := testCertTemplate("intermediate", true)
	inter, interKey := testCert(t, interTmpl, root, rootKey)

	leafTmpl := testCertTemplate("leaf", false)
	leaf, _ := testCert(t, leafTmpl, inter, interKey)

	unrelatedTmpl := testCertTemplate("unrelated", false)
	unrelated, _ := testCert(t, unrelatedTmpl, root, rootKey)

	var pemData []byte
	for _, c := range []*x509.Certificate{unrelated, root, inter} {
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	path := filepath.Join(t.TempDir(), "chain.pem")
	if err := os.WriteFile(path, pemData, 0600); err != nil {
		t.Fatal(err)
	}

	chain, err := buildAIKChain(leaf, path)
	if err != nil {
		t.Fatalf("buildAIKChain: %s", err)
	}
	if len(chain) != 3 {
		t.Fatalf("chain length = %d, want 3", len(chain))
	}
	want := [][]byte{leaf.Raw, inter.Raw, root.Raw}
	for i := range want {
		if !bytes.Equal(chain[i], want[i]) {
			t.Errorf("chain[%d] = %q, want %q", i, x509Name(chain[i]), x509Name(want[i]))
		}
	}
}

func x509Name(der []byte) string {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "<invalid>"
	}
	return cert.Subject.String()
}

func TestAKAlgorithm(t *testing.T) {
	rsaTemplate := func(scheme tpm2.TPMIAlgRSAScheme, hash tpm2.TPMAlgID) *tpm2.TPMTPublic {
		return &tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgRSA,
			NameAlg: tpm2.TPMAlgSHA256,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
				Scheme: tpm2.TPMTRSAScheme{
					Scheme:  scheme,
					Details: tpm2.NewTPMUAsymScheme(scheme, &tpm2.TPMSSigSchemeRSASSA{HashAlg: hash}),
				},
				KeyBits: 2048,
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{}),
		}
	}
	eccTemplate := func(scheme tpm2.TPMIAlgECCScheme, hash tpm2.TPMAlgID) *tpm2.TPMTPublic {
		return &tpm2.TPMTPublic{
			Type:    tpm2.TPMAlgECC,
			NameAlg: tpm2.TPMAlgSHA256,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
				Scheme: tpm2.TPMTECCScheme{
					Scheme:  scheme,
					Details: tpm2.NewTPMUAsymScheme(scheme, &tpm2.TPMSSigSchemeECDSA{HashAlg: hash}),
				},
				CurveID: tpm2.TPMECCNistP256,
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
		}
	}

	cases := []struct {
		name    string
		pub     *tpm2.TPMTPublic
		wantAlg int
		want    crypto.Hash
		wantErr bool
	}{
		{"RSA SHA1", rsaTemplate(tpm2.TPMAlgRSASSA, tpm2.TPMAlgSHA1), -65535, crypto.SHA1, false},
		{"RSA SHA256", rsaTemplate(tpm2.TPMAlgRSASSA, tpm2.TPMAlgSHA256), -257, crypto.SHA256, false},
		{"RSA null scheme", rsaTemplate(tpm2.TPMAlgNull, tpm2.TPMAlgNull), -257, crypto.SHA256, false},
		{"ECC SHA256", eccTemplate(tpm2.TPMAlgECDSA, tpm2.TPMAlgSHA256), -7, crypto.SHA256, false},
		{"unsupported type", &tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash}, 0, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			alg, hash, scheme, err := akAlgorithm(tc.pub)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("akAlgorithm: %s", err)
			}
			if alg != tc.wantAlg || hash != tc.want {
				t.Errorf("alg=%d hash=%v scheme=%#x, want alg=%d hash=%v", alg, hash, scheme.Scheme, tc.wantAlg, tc.want)
			}
		})
	}
}

func TestPublicKeysEqual(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub := &tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			KeyBits: 2048,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: rsaKey.N.Bytes()}),
	}
	if err := publicKeysEqual(rsaPub, &rsaKey.PublicKey); err != nil {
		t.Errorf("RSA keys should match: %s", err)
	}
	otherRSA, _ := rsa.GenerateKey(rand.Reader, 2048)
	if err := publicKeysEqual(rsaPub, &otherRSA.PublicKey); err == nil {
		t.Errorf("different RSA keys matched")
	}

	eccKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := make([]byte, 32)
	y := make([]byte, 32)
	eccKey.X.FillBytes(x)
	eccKey.Y.FillBytes(y)
	eccPub := &tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: x},
			Y: tpm2.TPM2BECCParameter{Buffer: y},
		}),
	}
	if err := publicKeysEqual(eccPub, &eccKey.PublicKey); err != nil {
		t.Errorf("ECC keys should match: %s", err)
	}
}

func TestRawTPMSignature(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 256)
	rsaSig := tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgRSASSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgRSASSA, &tpm2.TPMSSignatureRSA{
			Hash: tpm2.TPMAlgSHA1,
			Sig:  tpm2.TPM2BPublicKeyRSA{Buffer: raw},
		}),
	}
	got, err := rawTPMSignature(rsaSig)
	if err != nil {
		t.Fatalf("rawTPMSignature RSA: %s", err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("RSA raw signature mismatch")
	}

	eccSig := tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgECDSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
			Hash:       tpm2.TPMAlgSHA256,
			SignatureR: tpm2.TPM2BECCParameter{Buffer: []byte{1}},
			SignatureS: tpm2.TPM2BECCParameter{Buffer: []byte{2}},
		}),
	}
	got, err = rawTPMSignature(eccSig)
	if err != nil {
		t.Fatalf("rawTPMSignature ECDSA: %s", err)
	}
	want := []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02}
	if !bytes.Equal(got, want) {
		t.Errorf("ECDSA raw signature = %x, want %x", got, want)
	}
}

func TestParseAIKTemplate(t *testing.T) {
	tmpl := &tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgRSA,
		NameAlg: tpm2.TPMAlgSHA256,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
			Scheme: tpm2.TPMTRSAScheme{
				Scheme:  tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA1}),
			},
			KeyBits: 2048,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, 20)}),
	}
	raw := tpm2.Marshal(tmpl)

	got, err := parseAIKTemplate(raw)
	if err != nil {
		t.Fatalf("parseAIKTemplate: %s", err)
	}
	if got.Type != tpm2.TPMAlgRSA {
		t.Errorf("type = %#x, want RSA", got.Type)
	}

	withPrefix := append([]byte{0x00, byte(len(raw))}, raw...)
	got, err = parseAIKTemplate(withPrefix)
	if err != nil {
		t.Fatalf("parseAIKTemplate with prefix: %s", err)
	}
	if got.Type != tpm2.TPMAlgRSA {
		t.Errorf("prefixed type = %#x, want RSA", got.Type)
	}
}
