// SPDX-License-Identifier: BSD-3-Clause

package krl

import (
	"crypto/dsa" //nolint:staticcheck // DSA is the subject: the test needs a real key
	"crypto/rand"
	"strings"
	"testing"
)

// TestParseRefusesDSACA: x/crypto v0.59.0 removed DSA (commit a1058eb), so a
// KRL whose certificate section names an ssh-dss CA is refused, as OpenSSH 10
// does; the error names the CA key and the type. The CA is a valid,
// generated 1024-bit DSA key in ssh wire format with a serial-list (0x20)
// subsection, so the KRL is well formed and parsed under x/crypto v0.58.0,
// which still knew DSA: only the removal makes it fail.
func TestParseRefusesDSACA(t *testing.T) {
	var priv dsa.PrivateKey
	if err := dsa.GenerateParameters(&priv.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&priv, rand.Reader); err != nil {
		t.Fatal(err)
	}
	k := &writer{}
	k.str([]byte("ssh-dss"))
	k.mpint(priv.P.Bytes())
	k.mpint(priv.Q.Bytes())
	k.mpint(priv.G.Bytes())
	k.mpint(priv.Y.Bytes())

	krl := header().section(sectionCertificates, certs(k.b, byte(certSerialList), u64s(7))).b
	_, err := Parse(krl)
	if err == nil {
		t.Fatal("a KRL naming an ssh-dss CA was accepted")
	}
	for _, want := range []string{"CA key", "ssh-dss"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}
