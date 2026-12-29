package peer

// Inputs: the random source and the transport key of an identity (certificateDER),
// and the certificates that the other device sent in the handshake (checkCertificate).
// Outputs: the DER bytes of the self-signed certificate (P-06), and the device
// identifier of the other device (P-03, P-08), or an error with a code of error.go.
// Calls: crypto/x509, crypto/mldsa and crypto/sha256. Nothing here writes to a log.

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"
)

const (
	// maxCertificateLength is the largest certificate that a session accepts, in bytes (P-07).
	maxCertificateLength = 8192
	// certificateName is the common name of the subject and the issuer (P-06).
	certificateName = "krypton-peer"
)

// errNoCertificate is the cause of CodeHandshakeFailed when the other device sends no certificate.
var errNoCertificate = errors.New("no certificate")

// errManyCertificates is the cause of CodeHandshakeFailed when the other device sends more than one certificate.
var errManyCertificates = errors.New("more than one certificate")

// errNotMLDSA is the cause of CodeWrongDeviceKey when the key is not ML-DSA-65.
var errNotMLDSA = errors.New("certificate key is not ML-DSA-65")

// certificateDER returns the DER bytes of the self-signed certificate of key (P-06).
// The key signs the certificate itself. The fields are fixed: serial number 1,
// the common name, and the validity period of P-06. There are no extensions.
func certificateDER(random io.Reader, key crypto.Signer) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: certificateName},
		NotBefore:    time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(random, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, &Error{Code: CodeKeyGeneration, Err: fmt.Errorf("certificate: %w", err)}
	}
	return der, nil
}

// checkCertificate checks the certificates that the other device sent and returns
// its device identifier (P-07, P-08). The checks run in this order. It looks only
// at the public key. It does not look at names, dates or an authority, so a wrong
// clock cannot block a session.
func checkCertificate(certs []*x509.Certificate) (DeviceID, error) {
	if len(certs) == 0 {
		return DeviceID{}, &Error{Code: CodeHandshakeFailed, Err: errNoCertificate}
	}
	for _, c := range certs {
		if c == nil {
			return DeviceID{}, &Error{Code: CodeHandshakeFailed, Err: errNoCertificate}
		}
		if len(c.Raw) > maxCertificateLength {
			return DeviceID{}, &Error{Code: CodeMessageTooLong, Err: fmt.Errorf("certificate has %d bytes, the limit is %d", len(c.Raw), maxCertificateLength)}
		}
	}
	if len(certs) > 1 {
		return DeviceID{}, &Error{Code: CodeHandshakeFailed, Err: errManyCertificates}
	}
	pub, ok := certs[0].PublicKey.(*mldsa.PublicKey)
	if !ok || pub == nil {
		return DeviceID{}, &Error{Code: CodeWrongDeviceKey, Err: errNotMLDSA}
	}
	encoding := pub.Bytes()
	if len(encoding) != signingPublicKeyLength {
		return DeviceID{}, &Error{Code: CodeWrongDeviceKey, Err: fmt.Errorf("certificate key has %d bytes, ML-DSA-65 has %d", len(encoding), signingPublicKeyLength)}
	}
	return DeviceID(sha256.Sum256(encoding)), nil
}
