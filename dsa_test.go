// SPDX-License-Identifier: BSD-3-Clause

package krl

import (
	"strings"
	"testing"
)

// TestParseRefusesDSACA: x/crypto v0.59.0 removed DSA (commit a1058eb), so a
// KRL whose certificate section names an ssh-dss CA is refused, as OpenSSH 10
// does; the error names the CA key and the type.
func TestParseRefusesDSACA(t *testing.T) {
	k := &writer{}
	k.str([]byte("ssh-dss"))
	for _, m := range [][]byte{{0x01}, {0x01}, {0x01}, {0x01}} { // p, q, g, y
		k.mpint(m)
	}
	krl := header().section(sectionCertificates, certs(k.b, byte(1), u64s(7))).b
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
