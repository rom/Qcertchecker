package smbscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
	"unicode/utf16"
)

type fakePolicy struct {
	smb1       bool
	dialects   map[uint16]bool
	ciphers    map[uint16]bool
	signingReq bool
}

func u16le(s string) []byte {
	var b []byte
	for _, r := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, r)
	}
	return b
}

func challengeMsg() []byte {
	var ti []byte
	av := func(id uint16, v string) {
		d := u16le(v)
		ti = binary.LittleEndian.AppendUint16(ti, id)
		ti = binary.LittleEndian.AppendUint16(ti, uint16(len(d)))
		ti = append(ti, d...)
	}
	av(1, "FILESRV01")
	av(2, "CORP")
	av(3, "filesrv01.corp.example")
	av(4, "corp.example")
	ti = append(ti, 0, 0, 0, 0)
	m := []byte("NTLMSSP\x00\x02\x00\x00\x00")
	m = append(m, make([]byte, 8)...) // target name
	m = binary.LittleEndian.AppendUint32(m, 0x02000000|0x00800000)
	m = append(m, make([]byte, 16)...) // challenge + reserved
	m = binary.LittleEndian.AppendUint16(m, uint16(len(ti)))
	m = binary.LittleEndian.AppendUint16(m, uint16(len(ti)))
	m = binary.LittleEndian.AppendUint32(m, 56)
	m = append(m, 10, 0, 0x44, 0x4f, 0, 0, 0, 15) // 10.0.20292? build 0x4f44 = 20292
	return append(m, ti...)
}

func fakeSMB(t *testing.T, p fakePolicy) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ntlmOID, _ := hex.DecodeString("060a2b06010401823702020a")
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				for {
					hdr := make([]byte, 4)
					if _, err := io.ReadFull(c, hdr); err != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint32(hdr))
					io.ReadFull(c, req)
					var resp []byte
					switch {
					case bytes.HasPrefix(req, []byte("\xffSMB")):
						if !p.smb1 {
							return
						}
						resp = make([]byte, 37)
						copy(resp, "\xffSMB")
						resp[4] = 0x72
					case binary.LittleEndian.Uint16(req[12:]) == 0: // NEGOTIATE
						n := int(binary.LittleEndian.Uint16(req[64+2:]))
						var best uint16
						for i := 0; i < n; i++ {
							d := binary.LittleEndian.Uint16(req[64+36+2*i:])
							if p.dialects[d] && d > best {
								best = d
							}
						}
						resp = append([]byte{}, req[:64]...)
						if best == 0 {
							binary.LittleEndian.PutUint32(resp[8:], 0xc00000bb) // STATUS_NOT_SUPPORTED
							resp = append(resp, make([]byte, 65)...)
							break
						}
						body := make([]byte, 64)
						binary.LittleEndian.PutUint16(body, 65)
						mode := uint16(1)
						if p.signingReq {
							mode |= 2
						}
						binary.LittleEndian.PutUint16(body[2:], mode)
						binary.LittleEndian.PutUint16(body[4:], best)
						binary.LittleEndian.PutUint32(body[24:], 0x44)
						sec := append([]byte{0x60, 0x10}, ntlmOID...)
						binary.LittleEndian.PutUint16(body[56:], 128)
						binary.LittleEndian.PutUint16(body[58:], uint16(len(sec)))
						resp = append(append(resp, body...), sec...)
						if best == 0x0311 {
							// Pick the first offered cipher we allow.
							off := int(binary.LittleEndian.Uint32(req[64+28:]))
							var chosen uint16
							for o := off; o+8 <= len(req); {
								typ := binary.LittleEndian.Uint16(req[o:])
								ln := int(binary.LittleEndian.Uint16(req[o+2:]))
								if typ == 2 {
									cnt := int(binary.LittleEndian.Uint16(req[o+8:]))
									for k := 0; k < cnt; k++ {
										ci := binary.LittleEndian.Uint16(req[o+10+2*k:])
										if p.ciphers[ci] && chosen == 0 {
											chosen = ci
										}
									}
								}
								o += 8 + ln
								for o%8 != 0 {
									o++
								}
							}
							resp = pad8(resp)
							binary.LittleEndian.PutUint32(resp[64+60:], uint32(len(resp)))
							binary.LittleEndian.PutUint16(resp[64+6:], 2)
							resp = append(resp, negContext(2, u16s(1, chosen))...)
							resp = pad8(resp)
							resp = append(resp, negContext(8, u16s(1, 2))...)
						}
					default: // SESSION_SETUP
						resp = append([]byte{}, req[:64]...)
						binary.LittleEndian.PutUint32(resp[8:], 0xc0000016)
						body := make([]byte, 8)
						ch := challengeMsg()
						binary.LittleEndian.PutUint16(body, 9)
						binary.LittleEndian.PutUint16(body[4:], 72)
						binary.LittleEndian.PutUint16(body[6:], uint16(len(ch)))
						resp = append(append(resp, body...), ch...)
					}
					out := make([]byte, 4)
					binary.BigEndian.PutUint32(out, uint32(len(resp)))
					c.Write(append(out, resp...))
				}
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestSMBLegacy(t *testing.T) {
	port := fakeSMB(t, fakePolicy{smb1: true, dialects: map[uint16]bool{0x0210: true, 0x0300: true, 0x0311: true}, ciphers: map[uint16]bool{2: true}})
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.SMB1 || r.SigningRequired || !r.SigningEnabled || r.MaxDialect != "SMB 3.1.1" {
		t.Fatalf("%+v", r)
	}
	sup := map[string]bool{}
	for _, d := range r.Dialects {
		sup[d.Name] = d.Supported
	}
	if sup["SMB 2.0.2"] || !sup["SMB 2.1"] || !sup["SMB 3.1.1"] {
		t.Errorf("dialects %+v", r.Dialects)
	}
	if len(r.Ciphers) != 1 || r.Ciphers[0] != "AES-128-GCM" || len(r.SigningAlgorithms) != 1 || r.SigningAlgorithms[0] != "AES-GMAC" {
		t.Errorf("ciphers %v signing %v", r.Ciphers, r.SigningAlgorithms)
	}
	if r.NetBIOSComputer != "FILESRV01" || r.DNSDomain != "corp.example" || r.OSVersion == "" {
		t.Errorf("ntlm info %+v", r)
	}
	if len(r.AuthMechanisms) != 1 || r.AuthMechanisms[0] != "NTLMSSP" {
		t.Errorf("mechs %v", r.AuthMechanisms)
	}
}

func TestSMBHardened(t *testing.T) {
	port := fakeSMB(t, fakePolicy{dialects: map[uint16]bool{0x0311: true}, ciphers: map[uint16]bool{4: true, 2: true}, signingReq: true})
	r, err := Scan(context.Background(), "127.0.0.1", port, Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if r.SMB1 || !r.SigningRequired || len(r.Ciphers) != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestWindowsVersion(t *testing.T) {
	if WindowsVersion(6, 1, 7601) != "6.1 build 7601 (Windows 7 / Server 2008 R2)" || WindowsVersion(10, 0, 20348) != "10.0 build 20348 (Windows Server 2022)" {
		t.Fatal("version names")
	}
}
