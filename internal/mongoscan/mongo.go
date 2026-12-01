// Package mongoscan checks a MongoDB server (TCP 27017): whether it
// accepts TLS and/or unencrypted connections, whether TLS asks for a client
// certificate, the server's wire version (from the "hello"/isMaster
// handshake every driver sends, which needs no authentication) and whether
// an unauthenticated client can run listDatabases. Only success and the
// number of databases are recorded, never their names or any data.
package mongoscan

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	SNI     string
}

const (
	opReply = 1
	opQuery = 2004
	opMsg   = 2013
)

// WireVersion names the release that introduced a maxWireVersion.
func WireVersion(w int) string {
	switch {
	case w >= 25:
		return "8.0+"
	case w >= 21:
		return "7.0"
	case w >= 17:
		return "6.0"
	case w >= 13:
		return "5.0"
	case w == 9:
		return "4.4"
	case w == 8:
		return "4.2"
	case w == 7:
		return "4.0"
	case w == 6:
		return "3.6"
	case w == 5:
		return "3.4"
	case w == 4:
		return "3.2"
	case w == 3:
		return "3.0"
	}
	return "2.6 or older"
}

func header(n int, id int32, op int32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(n+16))
	b = binary.LittleEndian.AppendUint32(b, uint32(id))
	b = binary.LittleEndian.AppendUint32(b, 0)
	return binary.LittleEndian.AppendUint32(b, uint32(op))
}

// queryCmd builds a legacy OP_QUERY on admin.$cmd (accepted by every
// version for the handshake).
func queryCmd(id int32, doc []byte) []byte {
	body := binary.LittleEndian.AppendUint32(nil, 0) // flags
	body = append(body, "admin.$cmd\x00"...)
	body = binary.LittleEndian.AppendUint32(body, 0)          // skip
	body = binary.LittleEndian.AppendUint32(body, 0xffffffff) // return -1
	body = append(body, doc...)
	return append(header(len(body), id, opQuery), body...)
}

// msgCmd builds an OP_MSG (MongoDB 3.6+).
func msgCmd(id int32, doc []byte) []byte {
	body := binary.LittleEndian.AppendUint32(nil, 0) // flagBits
	body = append(body, 0)                           // section kind 0
	body = append(body, doc...)
	return append(header(len(body), id, opMsg), body...)
}

func readReply(r io.Reader) (map[string]any, error) {
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(binary.LittleEndian.Uint32(h[:]))
	if n < 16 || n > 48<<20 {
		return nil, errors.New("bad MongoDB message length")
	}
	body := make([]byte, n-16)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	switch int32(binary.LittleEndian.Uint32(h[12:])) {
	case opReply:
		if len(body) < 20 {
			return nil, errors.New("short OP_REPLY")
		}
		d, _, err := decodeDoc(body[20:])
		return d, err
	case opMsg:
		if len(body) < 5 || body[4] != 0 {
			return nil, errors.New("unexpected OP_MSG")
		}
		d, _, err := decodeDoc(body[5:])
		return d, err
	}
	return nil, errors.New("unexpected MongoDB opcode")
}

func dial(ctx context.Context, addr string, o Options) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	if o.Dial != nil {
		return o.Dial(dctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(dctx, "tcp", addr)
}

// tlsConn performs a TLS handshake that offers no client certificate,
// noting whether the server asked for one.
func tlsConn(ctx context.Context, c net.Conn, o Options, requested *bool) (*tls.Conn, error) {
	tc := tls.Client(c, &tls.Config{ServerName: o.SNI, InsecureSkipVerify: true, // the chain is verified by the TLS scan
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			*requested = true
			return &tls.Certificate{}, nil
		}})
	tc.SetDeadline(time.Now().Add(o.Timeout))
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return tc, nil
}

// session runs hello and listDatabases on c.
func session(c net.Conn, o Options, res *model.MongoDBResult) error {
	c.SetDeadline(time.Now().Add(o.Timeout))
	if _, err := c.Write(queryCmd(1, encodeDoc(kv{"isMaster", int32(1)}, kv{"helloOk", true}))); err != nil {
		return err
	}
	hello, err := readReply(c)
	if err != nil {
		return fmt.Errorf("no MongoDB handshake reply: %w", err)
	}
	if ok, _ := num(hello["ok"]); ok != 1 {
		return errors.New("MongoDB handshake refused")
	}
	if w, ok := num(hello["maxWireVersion"]); ok {
		res.MaxWireVersion = int(w)
		res.Version = WireVersion(int(w))
	}
	if s, ok := hello["setName"].(string); ok {
		res.ReplicaSet = s
	}
	if s, ok := hello["msg"].(string); ok && s == "isdbgrid" {
		res.Mongos = true
	}
	if arr, ok := hello["compression"].([]any); ok {
		for _, x := range arr {
			if s, ok := x.(string); ok {
				res.Compression = append(res.Compression, s)
			}
		}
	}
	// Does an unauthenticated client get data? Only the outcome and the
	// count are kept.
	cmd := encodeDoc(kv{"listDatabases", int32(1)}, kv{"nameOnly", true}, kv{"$db", "admin"})
	var req []byte
	if res.MaxWireVersion >= 6 {
		req = msgCmd(2, cmd)
	} else {
		req = queryCmd(2, encodeDoc(kv{"listDatabases", int32(1)}, kv{"nameOnly", true}))
	}
	if _, err := c.Write(req); err != nil {
		return nil
	}
	ld, err := readReply(c)
	if err != nil {
		return nil
	}
	auth := true
	if ok, _ := num(ld["ok"]); ok == 1 {
		auth = false
		if arr, ok := ld["databases"].([]any); ok {
			res.Databases = len(arr)
		}
	} else if code, ok := num(ld["code"]); ok {
		res.AuthError = "code " + strconv.Itoa(int(code))
		if s, ok := ld["codeName"].(string); ok {
			res.AuthError = s + " (" + strconv.Itoa(int(code)) + ")"
		}
	}
	res.AuthRequired = &auth
	return nil
}

// Scan probes TLS and unencrypted access on host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.MongoDBResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := &model.MongoDBResult{}
	var tlsErr, plainErr error

	if c, err := dial(ctx, addr, o); err != nil {
		return nil, err
	} else {
		tc, err := tlsConn(ctx, c, o, &res.ClientCertRequested)
		if err == nil {
			res.TLS = true
			if err := session(tc, o, res); err != nil && res.ClientCertRequested {
				res.Error = "TLS session ended: client certificate required"
			}
			tc.Close()
		} else {
			tlsErr = err
		}
		c.Close()
	}
	if c, err := dial(ctx, addr, o); err == nil {
		plain := &model.MongoDBResult{}
		if err := session(c, o, plain); err == nil {
			res.Plaintext = true
			if res.MaxWireVersion == 0 {
				res.MaxWireVersion, res.Version, res.ReplicaSet, res.Mongos, res.Compression = plain.MaxWireVersion, plain.Version, plain.ReplicaSet, plain.Mongos, plain.Compression
			}
			if plain.AuthRequired != nil {
				res.PlainAuthRequired = plain.AuthRequired
				if res.AuthRequired == nil {
					res.AuthRequired = plain.AuthRequired
				}
				res.Databases = max(res.Databases, plain.Databases)
				if res.AuthError == "" {
					res.AuthError = plain.AuthError
				}
			}
		} else {
			plainErr = err
		}
		c.Close()
	}
	if !res.TLS && !res.Plaintext {
		if tlsErr != nil {
			return nil, fmt.Errorf("not a MongoDB server (TLS: %v; plain: %v)", tlsErr, plainErr)
		}
		return nil, plainErr
	}
	return res, nil
}
