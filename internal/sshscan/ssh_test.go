package sshscan

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// fakeServer speaks just enough SSH to send a KEXINIT and answer one
// KEXDH_INIT with an Ed25519 host key.
func fakeServer(t *testing.T, kex, hostKeys string) (string, int, []byte) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	blob := putStr(nil, []byte("ssh-ed25519"))
	blob = putStr(blob, pub)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				c.Write([]byte("SSH-2.0-OpenSSH_9.9 FakeOS\r\n"))
				sc := &conn{c: c, br: bufio.NewReader(c), timeout: 5 * time.Second}
				if _, err := sc.br.ReadString('\n'); err != nil {
					return
				}
				ki := buildKexInit(strings.Split(kex, ","), strings.Split(hostKeys, ","),
					[]string{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-cbc"},
					[]string{"hmac-sha2-256-etm@openssh.com", "hmac-sha1"}, []string{"none"})
				sc.writePacket(ki)
				if _, err := sc.readUntil(msgKexInit); err != nil {
					return
				}
				if _, err := sc.readUntil(msgKexDHInit); err != nil {
					return
				}
				reply := []byte{msgKexDHReply}
				reply = putStr(reply, blob)
				reply = putStr(reply, make([]byte, 32))
				reply = putStr(reply, []byte("sig"))
				sc.writePacket(reply)
			}(c)
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	return "127.0.0.1", a.Port, blob
}

func TestScanFake(t *testing.T) {
	host, port, _ := fakeServer(t, "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group1-sha1", "ssh-ed25519")
	res, err := Scan(context.Background(), host, port, Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Software != "OpenSSH_9.9" || res.ProtoVersion != "2.0" || res.Comments != "FakeOS" {
		t.Errorf("banner parse: %+v", res)
	}
	if res.KexAlgorithms[0].Quantum != model.QuantumHybrid || res.KexAlgorithms[3].Strength != insecure {
		t.Errorf("kex ratings: %+v", res.KexAlgorithms)
	}
	if res.StrictKex {
		t.Error("strict kex wrongly detected")
	}
	if len(res.HostKeys) != 1 || res.HostKeys[0].KeyAlgorithm != "Ed25519" || !strings.HasPrefix(res.HostKeys[0].FingerprintSHA256, "SHA256:") {
		t.Fatalf("host keys: %+v errors %v", res.HostKeys, res.HostKeyErrors)
	}
}

func TestNotSSH(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		if c != nil {
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			c.Close()
		}
	}()
	_, err := Scan(context.Background(), "127.0.0.1", l.Addr().(*net.TCPAddr).Port, Options{Timeout: 2 * time.Second})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestKeyGroups(t *testing.T) {
	got := keyGroups([]string{"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"})
	if len(got) != 3 {
		t.Fatalf("%v", got)
	}
}
