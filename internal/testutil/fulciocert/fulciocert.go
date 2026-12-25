// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fulciocert makes certificates for tests that look like those of the
// certificate authority of Sigstore. They are self-signed: that anybody can
// make one is why an attestation proves nothing until it is verified.
package fulciocert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"
)

// New returns a certificate (base64 of the DER form) that names a source
// repository and a commit, or neither when repository is empty.
func New(t testing.TB, repository, commit string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ext := func(last int, v string) pkix.Extension {
		der, err := asn1.MarshalWithParams(v, "utf8")
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, last}, Value: der}
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	if repository != "" {
		tmpl.ExtraExtensions = []pkix.Extension{ext(12, repository), ext(13, commit)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}
