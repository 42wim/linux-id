package ctap2

// TPMAttestation is the CTAP2 "tpm" attestation statement. The caller
// assembles the surrounding {fmt, authData, attStmt} response.
type TPMAttestation struct {
	Ver      string
	Alg      int
	X5c      [][]byte
	Sig      []byte
	CertInfo []byte
	PubArea  []byte
}
