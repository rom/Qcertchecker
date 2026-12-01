package mongoscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

type peek struct {
	net.Conn
	r *bufio.Reader
}

func (p peek) Read(b []byte) (int, error) { return p.r.Read(b) }

func reply(op int32, id int32, doc []byte) []byte {
	var body []byte
	if op == opReply {
		body = binary.LittleEndian.AppendUint32(nil, 0)
		body = binary.LittleEndian.AppendUint64(body, 0)
		body = binary.LittleEndian.AppendUint32(body, 0)
		body = binary.LittleEndian.AppendUint32(body, 1)
	} else {
		body = append(binary.LittleEndian.AppendUint32(nil, 0), 0)
	}
	b := header(len(body)+len(doc), 99, op)
	binary.LittleEndian.PutUint32(b[8:], uint32(id))
	return append(append(b, body...), doc...)
}

// arrayDoc encodes {"databases": [{name: "x"}, ...]} with n entries.
func listReply(n int) []byte {
	var arr []byte
	for i := 0; i < n; i++ {
		d := encodeDoc(kv{"name", "db" + itoa(i)})
		arr = append(arr, 0x03)
		arr = append(append(arr, itoa(i)...), 0)
		arr = append(arr, d...)
	}
	arrDoc := binary.LittleEndian.AppendUint32(nil, uint32(len(arr)+5))
	arrDoc = append(append(arrDoc, arr...), 0)
	body := []byte{0x04}
	body = append(append(body, "databases"...), 0)
	body = append(body, arrDoc...)
	ok := encodeDoc(kv{"ok", int32(1)})
	body = append(body, ok[4:len(ok)-1]...)
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(body)+5))
	return append(append(out, body...), 0)
}

// fakeMongo: mode "tls", "plain" or "both"; auth on/off; client certs.
func fakeMongo(t *testing.T, mode string, auth, clientCert bool) int {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	certs := srv.TLS.Certificates
	srv.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				br := bufio.NewReader(c)
				first, err := br.Peek(1)
				if err != nil {
					return
				}
				var conn net.Conn = peek{c, br}
				if first[0] == 0x16 {
					if mode == "plain" {
						return
					}
					cfg := &tls.Config{Certificates: certs}
					if clientCert {
						cfg.ClientAuth = tls.RequireAnyClientCert
					}
					tc := tls.Server(conn, cfg)
					if tc.Handshake() != nil {
						return
					}
					conn = tc
				} else if mode == "tls" {
					return
				}
				for {
					var h [16]byte
					if _, err := io.ReadFull(conn, h[:]); err != nil {
						return
					}
					body := make([]byte, binary.LittleEndian.Uint32(h[:])-16)
					io.ReadFull(conn, body)
					id := int32(binary.LittleEndian.Uint32(h[4:]))
					switch int32(binary.LittleEndian.Uint32(h[12:])) {
					case opQuery:
						conn.Write(reply(opReply, id, encodeDoc(kv{"ismaster", true}, kv{"maxWireVersion", int32(21)}, kv{"setName", "rs0"}, kv{"ok", int32(1)})))
					case opMsg:
						if auth {
							conn.Write(reply(opMsg, id, encodeDoc(kv{"ok", int32(0)}, kv{"code", int32(13)}, kv{"codeName", "Unauthorized"})))
						} else {
							conn.Write(reply(opMsg, id, listReply(3)))
						}
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestMongo(t *testing.T) {
	ctx := context.Background()
	o := Options{Timeout: 2 * time.Second}
	r, err := Scan(ctx, "127.0.0.1", fakeMongo(t, "plain", false, false), o)
	if err != nil || r.TLS || !r.Plaintext || r.Version != "7.0" || r.ReplicaSet != "rs0" || r.AuthRequired == nil || *r.AuthRequired || r.Databases != 3 {
		t.Fatalf("open plain: %+v %v", r, err)
	}
	r, err = Scan(ctx, "127.0.0.1", fakeMongo(t, "tls", true, false), o)
	if err != nil || !r.TLS || r.Plaintext || r.AuthRequired == nil || !*r.AuthRequired || r.AuthError != "Unauthorized (13)" {
		t.Fatalf("tls auth: %+v %v", r, err)
	}
	r, err = Scan(ctx, "127.0.0.1", fakeMongo(t, "both", true, true), o)
	if err != nil || !r.TLS || !r.Plaintext || !r.ClientCertRequested || r.PlainAuthRequired == nil || !*r.PlainAuthRequired {
		t.Fatalf("both: %+v %v", r, err)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	defer ln.Close()
	if _, err := Scan(ctx, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, o); err == nil {
		t.Error("non-MongoDB accepted")
	}
}
