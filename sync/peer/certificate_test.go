package peer

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"testing"
	"time"
)

// detSigner signs with the deterministic form of ML-DSA, as doc/vectors does, so
// that the certificate bytes do not depend on randomness.
type detSigner struct {
	key *mldsa.PrivateKey
}

// Public returns the public key of the signer.
func (s detSigner) Public() crypto.PublicKey {
	return s.key.PublicKey()
}

// Sign signs msg deterministically. The reader is not used.
func (s detSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.SignDeterministic(msg, opts)
}

// parseSelfSigned makes a certificate with the fields of certificateDER and the given
// extensions, signs it with signer and parses it, so that the tests get what a peer sends.
func parseSelfSigned(t *testing.T, signer crypto.Signer, extra []pkix.Extension) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: certificateName},
		NotBefore:       time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:        time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
		ExtraExtensions: extra,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// transportSigner returns the test signer of the transport seed of peer.json.
func transportSigner(t *testing.T, seed []byte) detSigner {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return detSigner{key: key}
}

func TestCertificateDERMatchesVector(t *testing.T) {
	seed := vectorBytes(t, "peer.json", "certificate", "seed")
	want := vectorBytes(t, "peer.json", "certificate", "")

	der, err := certificateDER(bytes.NewReader(nil), transportSigner(t, seed))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(der, want) {
		t.Errorf("certificate has %d bytes, want the %d bytes of the vector", len(der), len(want))
	}
}

func TestCertificateFields(t *testing.T) {
	seed := vectorBytes(t, "peer.json", "certificate", "seed")
	der, err := certificateDER(rand.Reader, transportSigner(t, seed))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cert.Extensions); n != 0 {
		t.Errorf("certificate has %d extensions, want none", n)
	}
	if cert.Subject.CommonName != "krypton-peer" || cert.Issuer.CommonName != "krypton-peer" {
		t.Errorf("common names = %q and %q, want krypton-peer", cert.Subject.CommonName, cert.Issuer.CommonName)
	}
	if cert.SerialNumber.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("serial number = %v, want 1", cert.SerialNumber)
	}
	if !cert.NotBefore.Equal(time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("not before = %v", cert.NotBefore)
	}
	if !cert.NotAfter.Equal(time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)) {
		t.Errorf("not after = %v", cert.NotAfter)
	}
	if _, ok := cert.PublicKey.(*mldsa.PublicKey); !ok {
		t.Errorf("public key is %T, want *mldsa.PublicKey", cert.PublicKey)
	}
}

func TestCheckCertificateReturnsDeviceIdentifier(t *testing.T) {
	der := vectorBytes(t, "peer.json", "certificate", "")
	want := vectorBytes(t, "peer.json", "device-identifier", "")

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id, err := checkCertificate([]*x509.Certificate{cert})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(id[:], want) {
		t.Errorf("identifier = %x, want %x", id[:], want)
	}
}

func TestCheckCertificateRefusals(t *testing.T) {
	seed := vectorBytes(t, "peer.json", "certificate", "seed")
	valid := parseSelfSigned(t, transportSigner(t, seed), nil)

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaCert := parseSelfSigned(t, ecKey, nil)

	mldsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	cert44 := parseSelfSigned(t, detSigner{key: mldsa44}, nil)
	cert87 := parseSelfSigned(t, detSigner{key: mldsa87}, nil)

	// An extension of about 9,000 bytes makes the certificate longer than the limit.
	tooLong := parseSelfSigned(t, transportSigner(t, seed), []pkix.Extension{{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
		Value: bytes.Repeat([]byte{0x04}, 9000),
	}})
	if len(tooLong.Raw) <= maxCertificateLength {
		t.Fatalf("test certificate has %d bytes, want more than %d", len(tooLong.Raw), maxCertificateLength)
	}

	tests := []struct {
		name  string
		certs []*x509.Certificate
		want  Code
	}{
		{name: "no certificate", certs: nil, want: CodeHandshakeFailed},
		{name: "nil certificate", certs: []*x509.Certificate{nil}, want: CodeHandshakeFailed},
		{name: "two valid certificates", certs: []*x509.Certificate{valid, valid}, want: CodeHandshakeFailed},
		{name: "two certificates, one ECDSA", certs: []*x509.Certificate{ecdsaCert, valid}, want: CodeHandshakeFailed},
		{name: "certificate too long", certs: []*x509.Certificate{tooLong}, want: CodeMessageTooLong},
		{name: "too long before two certificates", certs: []*x509.Certificate{tooLong, valid}, want: CodeMessageTooLong},
		{name: "ECDSA key", certs: []*x509.Certificate{ecdsaCert}, want: CodeWrongDeviceKey},
		{name: "ML-DSA-44 key", certs: []*x509.Certificate{cert44}, want: CodeWrongDeviceKey},
		{name: "ML-DSA-87 key", certs: []*x509.Certificate{cert87}, want: CodeWrongDeviceKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, err := checkCertificate(tt.certs)
			if err == nil {
				t.Fatalf("checkCertificate accepted the certificate with identifier %x", id[:])
			}
			if got := codeOf(err); got != tt.want {
				t.Errorf("code = %q, want %q (error: %v)", got, tt.want, err)
			}
			if id != (DeviceID{}) {
				t.Errorf("identifier %x returned with an error", id[:])
			}
		})
	}
}
