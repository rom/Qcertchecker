package ikescan

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// policy says which transform IDs a fake responder accepts per type.
type policy map[int]map[int]bool

func parseAllProposals(sa []byte) [][]transform {
	var out [][]transform
	for len(sa) >= 8 {
		l := int(binary.BigEndian.Uint16(sa[2:]))
		if l < 8 || l > len(sa) {
			break
		}
		out = append(out, parseV2SA(sa[:l]))
		sa = sa[l:]
	}
	return out
}

// fakeIKE runs a UDP responder implementing just enough IKEv2 SA_INIT
// negotiation (and an IKEv1 aggressive-mode answer when v1 is true).
func fakeIKE(t *testing.T, pol policy, preferredGroup int, v1 bool) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			in := append([]byte(nil), buf[:n]...)
			if in[17]>>4 == 1 {
				if !v1 {
					continue
				}
				// IKEv1: answer with an SA echoing the first transform, plus HASH for aggressive mode.
				sa := []byte{0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 28, 1, 1, 0, 1, 0, 0, 0, 20, 1, 1, 0, 0,
					0x80, 1, 0, 5, 0x80, 2, 0, 2, 0x80, 3, 0, 1, 0x80, 4, 0, 2}
				pls := []payload{{1, sa}}
				if in[18] == 4 {
					pls = append(pls, payload{8, make([]byte, 20)})
				}
				out := encodeMessage(in[:8], in[18], 0, 0x10, pls)
				pc.WriteTo(out, addr)
				continue
			}
			// IKEv2: find SA and KE payloads.
			next := int(in[16])
			p := in[28:]
			var props [][]transform
			ke := 0
			for next != 0 && len(p) >= 4 {
				l := int(binary.BigEndian.Uint16(p[2:]))
				body := p[4:l]
				if next == plSA {
					props = parseAllProposals(body)
				}
				if next == plKE {
					ke = int(binary.BigEndian.Uint16(body))
				}
				next = int(p[0])
				p = p[l:]
			}
			var chosen []transform
			for _, pr := range props {
				byType := map[int][]transform{}
				for _, tr := range pr {
					byType[tr.typ] = append(byType[tr.typ], tr)
				}
				ok := true
				var pick []transform
				for typ, list := range byType {
					found := false
					if typ == ttKE {
						for _, tr := range list {
							if tr.id == preferredGroup {
								pick = append(pick, tr)
								found = true
							}
						}
					}
					for _, tr := range list {
						if !found && pol[typ][tr.id] {
							pick = append(pick, tr)
							found = true
						}
					}
					if !found {
						ok = false
					}
				}
				if ok {
					chosen = pick
					break
				}
			}
			var pls []payload
			switch {
			case chosen == nil:
				pls = []payload{notify(ntNoProposal, nil)}
			default:
				var g int
				for _, tr := range chosen {
					if tr.typ == ttKE {
						g = tr.id
					}
				}
				if g != ke {
					pls = []payload{notify(ntInvalidKE, []byte{byte(g >> 8), byte(g)})}
				} else {
					pls = []payload{{plSA, encodeProposals([]proposal{chosen})}, {plKE, []byte{0, byte(g), 0, 0, 1, 2, 3}},
						notify(ntFragSupported, nil), {plCERTRQ, append([]byte{4}, make([]byte, 40)...)}, {plVendor, []byte("strongSwan-like")}}
				}
			}
			out := encodeMessage(in[:8], 34, 0x20, 0x20, pls)
			copy(out[8:16], bytes.Repeat([]byte{9}, 8))
			pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func set(ids ...int) map[int]bool {
	m := map[int]bool{}
	for _, i := range ids {
		m[i] = true
	}
	return m
}

func TestIKEv2Enumeration(t *testing.T) {
	pol := policy{ttEncr: set(20, 12), ttPRF: set(5, 2), ttInteg: set(12), ttKE: set(31, 19, 14), ttADDKE: set(36)}
	port := fakeIKE(t, pol, 31, false)
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IKEv2 || r.PreferredGroup != "Curve25519" || !r.Fragmentation || r.CertRequests != 2 {
		t.Fatalf("%+v", r)
	}
	sup := map[string]bool{}
	for _, tr := range r.Transforms {
		if tr.Supported {
			sup[tr.Name] = true
		}
	}
	for _, want := range []string{"AES-GCM-16 256", "AES-CBC 128", "PRF HMAC-SHA1", "HMAC-SHA2-256-128", "MODP-2048", "ECP-256 (P-256)", "ML-KEM-768 (additional key exchange)"} {
		if !sup[want] {
			t.Errorf("%s not detected (%v)", want, sup)
		}
	}
	for _, not := range []string{"3DES", "DES", "MODP-1024", "PRF HMAC-MD5", "ML-KEM-1024 (additional key exchange)"} {
		if sup[not] {
			t.Errorf("%s wrongly detected", not)
		}
	}
	if r.IKEv1MainMode || r.IKEv1Aggressive {
		t.Error("IKEv1 wrongly detected")
	}
}

func TestIKEv1AggressiveAndNATT(t *testing.T) {
	port := fakeIKE(t, policy{ttEncr: set(12), ttPRF: set(2), ttInteg: set(2), ttKE: set(2)}, 2, true)
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: time.Second, Quick: true})
	if err != nil {
		t.Fatal(err)
	}
	if !r.IKEv1MainMode || !r.IKEv1Aggressive || !r.IKEv1AggressivePSK {
		t.Fatalf("%+v", r)
	}
	if r.PreferredGroup != "MODP-1024" {
		t.Errorf("preferred %q", r.PreferredGroup)
	}
}

func TestNoResponder(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	defer pc.Close() // silently drops everything
	if _, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 300 * time.Millisecond}); err == nil {
		t.Fatal("expected error")
	}
}
