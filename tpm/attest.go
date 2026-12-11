package tpm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha1"
	_ "crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"os"
	"time"

	tpm2 "github.com/google/go-tpm/tpm2"
	"github.com/matejsmycka/linux-id/ctap2"
	"golang.org/x/crypto/cryptobyte"
	cryptobyteasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidAIKCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 3}
	oidFidoAAGUID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// AKInfo describes the loaded attestation key configuration.
type AKInfo struct {
	AAGUID   []byte // from the certificate's id-fido-gen-ce-aaguid, if present
	Alg      int    // COSE algorithm of the TPM attestation signature
	ChainLen int    // number of certificates in the x5c chain
}

type aikFile struct {
	Template    []byte
	Certificate []byte
}

type akConfig struct {
	template      tpm2.TPMTPublic
	chain         [][]byte
	certPub       crypto.PublicKey
	alg           int
	hash          crypto.Hash
	certifyScheme tpm2.TPMTSigScheme
	rawSig        bool
}

// SetRawSignature makes Attest emit the raw signature instead of a spec-shaped
// TPMT_SIGNATURE. Some relying-party libraries (notably Yubico's
// java-webauthn-server) pass attStmt.sig directly to Java's Signature.verify
// and therefore require the raw signature.
func (t *TPM) SetRawSignature(raw bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ak != nil {
		t.ak.rawSig = raw
	}
}

func rawTPMSignature(sig tpm2.TPMTSignature) ([]byte, error) {
	switch sig.SigAlg {
	case tpm2.TPMAlgRSASSA:
		rsassa, err := sig.Signature.RSASSA()
		if err != nil {
			return nil, fmt.Errorf("RSASSA signature: %w", err)
		}
		return rsassa.Sig.Buffer, nil
	case tpm2.TPMAlgRSAPSS:
		rsapss, err := sig.Signature.RSAPSS()
		if err != nil {
			return nil, fmt.Errorf("RSAPSS signature: %w", err)
		}
		return rsapss.Sig.Buffer, nil
	case tpm2.TPMAlgECDSA:
		ecdsaSig, err := sig.Signature.ECDSA()
		if err != nil {
			return nil, fmt.Errorf("ECDSA signature: %w", err)
		}
		r := new(big.Int).SetBytes(ecdsaSig.SignatureR.Buffer)
		s := new(big.Int).SetBytes(ecdsaSig.SignatureS.Buffer)
		var b cryptobyte.Builder
		b.AddASN1(cryptobyteasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1BigInt(r)
			b.AddASN1BigInt(s)
		})
		return b.Bytes()
	}
	return nil, fmt.Errorf("unsupported TPM signature algorithm %#x", sig.SigAlg)
}

// LoadAK loads an AIK template and certificate produced by akcli. The template
// is recreated in the TPM and must yield the public key in the certificate.
// The optional chainPath is a PEM bundle containing the certificate's issuers.
func (t *TPM) LoadAK(aikPath, chainPath string) (*AKInfo, error) {
	data, err := os.ReadFile(aikPath)
	if err != nil {
		return nil, fmt.Errorf("read AIK file: %w", err)
	}
	var f aikFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse AIK file: %w", err)
	}
	if len(f.Template) == 0 || len(f.Certificate) == 0 {
		return nil, fmt.Errorf("AIK file is missing Template or Certificate")
	}

	tmpl, err := parseAIKTemplate(f.Template)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(f.Certificate)
	if err != nil {
		return nil, fmt.Errorf("parse AIK certificate: %w", err)
	}
	if err := validateAIKCert(cert); err != nil {
		return nil, err
	}

	chain, err := buildAIKChain(cert, chainPath)
	if err != nil {
		return nil, err
	}

	alg, hash, scheme, err := akAlgorithm(tmpl)
	if err != nil {
		return nil, err
	}

	if err := t.verifyAKTemplate(tmpl, cert.PublicKey); err != nil {
		return nil, err
	}

	t.mu.Lock()
	t.ak = &akConfig{
		template:      *tmpl,
		chain:         chain,
		certPub:       cert.PublicKey,
		alg:           alg,
		hash:          hash,
		certifyScheme: scheme,
	}
	t.mu.Unlock()

	return &AKInfo{
		AAGUID:   certAAGUID(cert),
		Alg:      alg,
		ChainLen: len(chain),
	}, nil
}

func parseAIKTemplate(raw []byte) (*tpm2.TPMTPublic, error) {
	tmpl, err := tpm2.Unmarshal[tpm2.TPMTPublic](raw)
	if err != nil && len(raw) > 2 {
		// Older akcli versions occasionally emitted a TPM2B length prefix.
		tmpl, err = tpm2.Unmarshal[tpm2.TPMTPublic](raw[2:])
	}
	if err != nil {
		return nil, fmt.Errorf("parse AIK template: %w", err)
	}
	return tmpl, nil
}

func validateAIKCert(cert *x509.Certificate) error {
	if cert.Version != 3 {
		return fmt.Errorf("AIK certificate is not X.509 v3")
	}
	if cert.Subject.String() != "" {
		return fmt.Errorf("AIK certificate subject must be empty")
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		return fmt.Errorf("AIK certificate must have CA=false")
	}

	hasAIK := false
	for _, oid := range cert.UnknownExtKeyUsage {
		if oid.Equal(oidAIKCertificate) {
			hasAIK = true
			break
		}
	}
	if !hasAIK {
		return fmt.Errorf("AIK certificate is missing EKU %s", oidAIKCertificate)
	}

	hasSAN := false
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidSubjectAltName) {
			hasSAN = true
			break
		}
	}
	if !hasSAN {
		return fmt.Errorf("AIK certificate is missing subjectAltName")
	}

	now := time.Now()
	if now.Before(cert.NotBefore) {
		return fmt.Errorf("AIK certificate is not valid until %s", cert.NotBefore)
	}
	if now.After(cert.NotAfter) {
		return fmt.Errorf("AIK certificate expired on %s", cert.NotAfter)
	}
	return nil
}

func buildAIKChain(leaf *x509.Certificate, chainPath string) ([][]byte, error) {
	chain := [][]byte{leaf.Raw}
	if chainPath == "" {
		return chain, nil
	}

	data, err := os.ReadFile(chainPath)
	if err != nil {
		return nil, fmt.Errorf("read AK chain: %w", err)
	}

	var pool []*x509.Certificate
	rest := data
	for {
		block, tail := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = tail
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse AK chain certificate: %w", err)
		}
		pool = append(pool, c)
	}
	if len(pool) == 0 {
		return nil, fmt.Errorf("AK chain file contains no certificates")
	}

	current := leaf
	for !bytes.Equal(current.RawSubject, current.RawIssuer) {
		var issuer *x509.Certificate
		for _, c := range pool {
			if bytes.Equal(c.RawSubject, current.RawIssuer) && current.CheckSignatureFrom(c) == nil {
				issuer = c
				break
			}
		}
		if issuer == nil {
			log.Printf("TPM attestation: AK chain is missing the issuer %q", current.Issuer.String())
			break
		}
		chain = append(chain, issuer.Raw)
		current = issuer
	}
	return chain, nil
}

func akAlgorithm(pub *tpm2.TPMTPublic) (int, crypto.Hash, tpm2.TPMTSigScheme, error) {
	switch pub.Type {
	case tpm2.TPMAlgRSA:
		detail, err := pub.Parameters.RSADetail()
		if err != nil {
			return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template RSA parameters: %w", err)
		}
		scheme := detail.Scheme.Scheme
		hashAlg := tpm2.TPMAlgID(0)
		switch scheme {
		case tpm2.TPMAlgRSASSA:
			rsassa, err := detail.Scheme.Details.RSASSA()
			if err != nil {
				return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template RSASSA parameters: %w", err)
			}
			hashAlg = rsassa.HashAlg
		case tpm2.TPMAlgNull:
			hashAlg = tpm2.TPMAlgSHA256
		default:
			return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template: unsupported RSA scheme %#x", scheme)
		}

		var alg int
		var hash crypto.Hash
		switch hashAlg {
		case tpm2.TPMAlgSHA1:
			alg, hash = -65535, crypto.SHA1
		case tpm2.TPMAlgSHA256:
			alg, hash = -257, crypto.SHA256
		default:
			return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template: unsupported RSA hash %#x", hashAlg)
		}

		certify := tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}
		if scheme == tpm2.TPMAlgNull {
			certify = tpm2.TPMTSigScheme{
				Scheme:  tpm2.TPMAlgRSASSA,
				Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSchemeHash{HashAlg: hashAlg}),
			}
		}
		return alg, hash, certify, nil

	case tpm2.TPMAlgECC:
		detail, err := pub.Parameters.ECCDetail()
		if err != nil {
			return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template ECC parameters: %w", err)
		}
		if detail.CurveID != tpm2.TPMECCNistP256 {
			return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template: unsupported curve %#x", detail.CurveID)
		}
		scheme := detail.Scheme.Scheme
		hashAlg := tpm2.TPMAlgSHA256
		if scheme == tpm2.TPMAlgECDSA {
			ecdsa, err := detail.Scheme.Details.ECDSA()
			if err != nil {
				return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template ECDSA parameters: %w", err)
			}
			hashAlg = ecdsa.HashAlg
		} else if scheme != tpm2.TPMAlgNull {
			return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template: unsupported ECC scheme %#x", scheme)
		}
		if hashAlg != tpm2.TPMAlgSHA256 {
			return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template: unsupported ECC hash %#x", hashAlg)
		}

		certify := tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}
		if scheme == tpm2.TPMAlgNull {
			certify = tpm2.TPMTSigScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256}),
			}
		}
		return -7, crypto.SHA256, certify, nil
	}

	return 0, 0, tpm2.TPMTSigScheme{}, fmt.Errorf("AIK template: unsupported key type %#x", pub.Type)
}

func (t *TPM) verifyAKTemplate(tmpl *tpm2.TPMTPublic, certPub crypto.PublicKey) error {
	conn, err := t.open()
	if err != nil {
		return fmt.Errorf("open tpm: %w", err)
	}
	defer conn.Close()

	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMRHOwner,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(*tmpl),
	}.Execute(conn)
	if err != nil {
		return fmt.Errorf("create AIK primary: %w", err)
	}
	defer func() {
		tpm2.FlushContext{FlushHandle: rsp.ObjectHandle}.Execute(conn)
	}()

	out, err := rsp.OutPublic.Contents()
	if err != nil {
		return fmt.Errorf("read AIK public area: %w", err)
	}
	if err := publicKeysEqual(out, certPub); err != nil {
		return fmt.Errorf("%w (re-run akcli to enroll a new AIK)", err)
	}
	return nil
}

func publicKeysEqual(tpmPub *tpm2.TPMTPublic, certPub crypto.PublicKey) error {
	switch tpmPub.Type {
	case tpm2.TPMAlgRSA:
		detail, err := tpmPub.Parameters.RSADetail()
		if err != nil {
			return fmt.Errorf("AIK RSA parameters: %w", err)
		}
		unique, err := tpmPub.Unique.RSA()
		if err != nil {
			return fmt.Errorf("AIK RSA unique: %w", err)
		}
		pub, err := tpm2.RSAPub(detail, unique)
		if err != nil {
			return fmt.Errorf("AIK RSA public key: %w", err)
		}
		certRSA, ok := certPub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("AIK certificate public key is not RSA")
		}
		if !pub.Equal(certRSA) {
			return fmt.Errorf("AIK template does not recreate the certificate public key")
		}
		return nil
	case tpm2.TPMAlgECC:
		detail, err := tpmPub.Parameters.ECCDetail()
		if err != nil {
			return fmt.Errorf("AIK ECC parameters: %w", err)
		}
		if detail.CurveID != tpm2.TPMECCNistP256 {
			return fmt.Errorf("AIK ECC curve %#x is not P-256", detail.CurveID)
		}
		unique, err := tpmPub.Unique.ECC()
		if err != nil {
			return fmt.Errorf("AIK ECC unique: %w", err)
		}
		x := new(big.Int).SetBytes(unique.X.Buffer)
		y := new(big.Int).SetBytes(unique.Y.Buffer)
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
		certECC, ok := certPub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("AIK certificate public key is not ECDSA")
		}
		if !pub.Equal(certECC) {
			return fmt.Errorf("AIK template does not recreate the certificate public key")
		}
		return nil
	}
	return fmt.Errorf("unsupported AIK key type %#x", tpmPub.Type)
}

func certAAGUID(cert *x509.Certificate) []byte {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidFidoAAGUID) {
			continue
		}
		var aaguid []byte
		if rest, err := asn1.Unmarshal(ext.Value, &aaguid); err == nil && len(rest) == 0 && len(aaguid) == 16 {
			return aaguid
		}
		if len(ext.Value) == 16 {
			return ext.Value
		}
		log.Printf("TPM attestation: ignoring malformed AAGUID extension")
		return nil
	}
	return nil
}

// Attest certifies the credential key with the configured AIK and returns
// the CTAP2 "tpm" attestation statement. authData is the full authenticator
// data for the registration and clientDataHash is the CTAP2 request field.
func (t *TPM) Attest(keyHandle, applicationParam, authData, clientDataHash []byte) (*ctap2.TPMAttestation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	ak := t.ak
	if ak == nil {
		return nil, fmt.Errorf("TPM attestation is not configured")
	}

	conn, err := t.open()
	if err != nil {
		return nil, fmt.Errorf("open tpm err: %w", err)
	}
	defer conn.Close()

	priv, pub, seed, err := decodeKeyHandle(keyHandle)
	if err != nil {
		return nil, fmt.Errorf("invalid key handle")
	}

	credHandle, credName, credPublic, err := loadCredentialChild(conn, priv, pub, seed, applicationParam)
	if err != nil {
		return nil, err
	}
	defer func() {
		tpm2.FlushContext{FlushHandle: credHandle}.Execute(conn)
	}()

	akRsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{
			Handle: tpm2.TPMRHOwner,
			Auth:   tpm2.PasswordAuth(nil),
		},
		InPublic: tpm2.New2B(ak.template),
	}.Execute(conn)
	if err != nil {
		return nil, fmt.Errorf("create AIK primary: %w", err)
	}
	defer func() {
		tpm2.FlushContext{FlushHandle: akRsp.ObjectHandle}.Execute(conn)
	}()

	out, err := akRsp.OutPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("read AIK public area: %w", err)
	}
	if err := publicKeysEqual(out, ak.certPub); err != nil {
		return nil, fmt.Errorf("%w (TPM was cleared or the AIK file is stale)", err)
	}

	h := ak.hash.New()
	h.Write(authData)
	h.Write(clientDataHash)
	extraData := h.Sum(nil)

	rsp, err := tpm2.Certify{
		ObjectHandle: tpm2.AuthHandle{
			Handle: credHandle,
			Name:   credName,
			Auth:   tpm2.PasswordAuth(nil),
		},
		SignHandle: tpm2.AuthHandle{
			Handle: akRsp.ObjectHandle,
			Name:   akRsp.Name,
			Auth:   tpm2.PasswordAuth(nil),
		},
		QualifyingData: tpm2.TPM2BData{Buffer: extraData},
		InScheme:       ak.certifyScheme,
	}.Execute(conn)
	if err != nil {
		return nil, fmt.Errorf("TPM2_Certify: %w", err)
	}

	certInfo := rsp.CertifyInfo.Bytes()
	if len(certInfo) == 0 {
		return nil, fmt.Errorf("TPM2_Certify returned no certInfo")
	}

	sigBytes := tpm2.Marshal(rsp.Signature)
	if ak.rawSig {
		sigBytes, err = rawTPMSignature(rsp.Signature)
		if err != nil {
			return nil, err
		}
	}

	return &ctap2.TPMAttestation{
		Ver:      "2.0",
		Alg:      ak.alg,
		X5c:      ak.chain,
		Sig:      sigBytes,
		CertInfo: certInfo,
		PubArea:  credPublic.Bytes(),
	}, nil
}
