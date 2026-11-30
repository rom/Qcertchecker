package tlsreg

import (
	"testing"

	"github.com/rom/qcertchecker/internal/model"
)

func TestDescribeSuite(t *testing.T) {
	cases := []struct {
		id       uint16
		kex      string
		cipher   string
		strength string
		pfs      bool
	}{
		{0xC02F, "ECDHE", "AES-128-GCM", "strong", true}, // ECDHE_RSA_WITH_AES_128_GCM_SHA256
		{0x1301, "(EC)DHE / KEM", "AES-128-GCM", "strong", true},
		{0x002F, "RSA", "AES-128-CBC", "weak", false},  // RSA_WITH_AES_128_CBC_SHA
		{0x000A, "RSA", "3DES-EDE-CBC", "weak", false}, // 3DES
		{0x0005, "RSA", "RC4-128", "insecure", false},  // RC4
		{0x0003, "RSA", "RC4-40", "insecure", false},   // export
		{0xC013, "ECDHE", "AES-128-CBC", "acceptable", true},
		{0xCCA8, "ECDHE", "CHACHA20-POLY1305", "strong", true},
		{0x0018, "DH", "RC4-128", "insecure", true}, // DH_anon
		{0x0002, "RSA", "NULL", "insecure", false},
	}
	for _, c := range cases {
		cs := DescribeSuite(c.id, "TLS 1.2")
		if cs.KeyExch != c.kex || cs.Cipher != c.cipher || cs.Strength != c.strength || cs.PFS != c.pfs {
			t.Errorf("%s: got kex=%q cipher=%q strength=%q pfs=%v (note %q)", cs.Name, cs.KeyExch, cs.Cipher, cs.Strength, cs.PFS, cs.Note)
		}
	}
}

func TestAllSuitesParse(t *testing.T) {
	for id := range ianaCipherSuites {
		cs := DescribeSuite(id, "")
		if cs.Bits == 0 && cs.Cipher != "NULL" {
			t.Errorf("%s (0x%04x): unparsed cipher %q", cs.Name, id, cs.Cipher)
		}
	}
}

func TestGroups(t *testing.T) {
	if g := DescribeGroup(4588, ""); g.Name != "X25519MLKEM768" || g.Quantum != model.QuantumHybrid {
		t.Fatalf("X25519MLKEM768: %+v", g)
	}
	if g := DescribeGroup(513, ""); g.Quantum != model.QuantumSafe {
		t.Fatalf("MLKEM768: %+v", g)
	}
	if g := DescribeGroup(29, ""); g.Quantum != model.QuantumVulnerable || g.Bits != 128 || g.Strength != "strong" {
		t.Fatalf("x25519: %+v", g)
	}
	if g := DescribeGroup(19, ""); g.Strength != "insecure" {
		t.Fatalf("secp192r1: %+v", g)
	}
	if !IsTLS13Suite(0x1301) || IsTLS13Suite(0xC02F) {
		t.Fatal("IsTLS13Suite")
	}
	if len(LegacySuites()) < 300 || len(TLS13Suites()) < 5 {
		t.Fatal("suite lists too short")
	}
	if VersionName(VersionTLS12) != "TLS 1.2" {
		t.Fatal("VersionName")
	}
}
