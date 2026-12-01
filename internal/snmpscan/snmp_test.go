package snmpscan

import (
	"context"
	"encoding/asn1"
	"net"
	"testing"
	"time"
)

// fakeAgent answers SNMPv3 discovery with a Report and v2c GetRequests for
// community "public" (v1 is disabled).
func fakeAgent(t *testing.T, v3 bool) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	engine := []byte{0x80, 0x00, 0x1f, 0x88, 0x03, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55} // net-snmp, MAC
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var ver struct {
				Version int
				Rest    asn1.RawValue
			}
			asn1.Unmarshal(buf[:n], &ver)
			switch ver.Version {
			case 3:
				if !v3 {
					continue
				}
				var m v3Message
				asn1.Unmarshal(buf[:n], &m)
				usm := seq(octets(engine), berInt(7), berInt(3600), octets(nil), octets(nil), octets(nil))
				report := tlv(0xa8, append(append(append(berInt(1), berInt(0)...), berInt(0)...),
					seq(seq([]byte{0x06, 0x0a, 0x2b, 6, 1, 6, 3, 15, 1, 1, 4, 0}, []byte{0x41, 0x01, 0x01}))...))
				out := seq(berInt(3), m.Global.FullBytes, octets(usm), seq(octets(engine), octets(nil), report))
				pc.WriteTo(out, addr)
			case 1:
				var m v2Message
				asn1.Unmarshal(buf[:n], &m)
				if string(m.Community) != "public" {
					continue // wrong community: agents stay silent
				}
				var p struct{ ID, E, I int }
				asn1.UnmarshalWithParams(m.PDU.FullBytes, &p, "tag:0")
				resp := tlv(0xa2, append(append(append(berInt(int64(p.ID)), berInt(0)...), berInt(0)...),
					seq(seq(sysDescrOID, octets([]byte("Linux fake 6.1 #1 SMP"))))...))
				pc.WriteTo(seq(berInt(1), octets(m.Community), resp), addr)
			}
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestSNMP(t *testing.T) {
	port := fakeAgent(t, true)
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 300 * time.Millisecond, Communities: []string{"public", "private"}})
	if err != nil {
		t.Fatal(err)
	}
	if !r.V3 || r.EngineEnterprise != "Net-SNMP" || r.EngineFormat != "MAC" || r.EngineData != "00:11:22:33:44:55" || r.EngineBoots != 7 || r.EngineUptime != "1h0m0s" {
		t.Fatalf("v3: %+v", r)
	}
	if len(r.V2cCommunities) != 1 || r.V2cCommunities[0] != "public" || len(r.V1Communities) != 0 || r.SysDescr != "Linux fake 6.1 #1 SMP" {
		t.Fatalf("communities: %+v", r)
	}
}

func TestSNMPSilent(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	if _, err := Scan(context.Background(), "127.0.0.1", pc.LocalAddr().(*net.UDPAddr).Port, Options{Timeout: 200 * time.Millisecond}); err == nil {
		t.Fatal("expected no response error")
	}
}

func TestDecodeEngineID(t *testing.T) {
	e, f, d := DecodeEngineID([]byte{0x80, 0, 0, 9, 4, 'r', 't', 'r', '1'})
	if e != "Cisco" || f != "text" || d != "rtr1" {
		t.Fatal(e, f, d)
	}
}
