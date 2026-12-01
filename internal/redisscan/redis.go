// Package redisscan checks a Redis or Valkey server (TCP 6379, TLS often
// 6380): whether it accepts TLS and/or unencrypted connections, whether TLS
// requires a client certificate (Redis' default with tls-auth-clients),
// and how it answers PING without credentials (PONG, NOAUTH or protected
// mode). Only when PING already proves that no authentication is needed is
// "INFO server" read, for the version. No keys are read.
package redisscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qcertchecker/internal/model"
)

// Options configure a scan.
type Options struct {
	Timeout time.Duration
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	SNI     string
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

func command(args ...string) []byte {
	b := []byte("*" + strconv.Itoa(len(args)) + "\r\n")
	for _, a := range args {
		b = append(b, "$"+strconv.Itoa(len(a))+"\r\n"+a+"\r\n"...)
	}
	return b
}

// readReply reads one RESP reply; bulk strings are returned as text.
func readReply(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("empty RESP line")
	}
	switch line[0] {
	case '+', '-', ':':
		return line, nil
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n > 1<<20 {
			return "", errors.New("bad RESP bulk length")
		}
		if n < 0 {
			return "$-1", nil
		}
		b := make([]byte, n+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		return string(b[:n]), nil
	}
	return "", fmt.Errorf("not a RESP reply: %.40q", line)
}

type probe struct {
	reply   string
	noAuth  bool
	info    map[string]string
	protect bool
}

func session(c net.Conn, o Options) (*probe, error) {
	c.SetDeadline(time.Now().Add(o.Timeout))
	br := bufio.NewReader(c)
	if _, err := c.Write(command("PING")); err != nil {
		return nil, err
	}
	r, err := readReply(br)
	if err != nil {
		return nil, err
	}
	p := &probe{reply: r}
	switch {
	case r == "+PONG":
		p.noAuth = true
	case strings.HasPrefix(r, "-NOAUTH"), strings.HasPrefix(r, "-WRONGPASS"), strings.HasPrefix(r, "-NOPERM"):
	case strings.HasPrefix(r, "-DENIED"):
		p.protect = true
	default:
		return nil, fmt.Errorf("unexpected PING reply %.60q", r)
	}
	if p.noAuth {
		if _, err := c.Write(command("INFO", "server")); err == nil {
			if s, err := readReply(br); err == nil {
				p.info = map[string]string{}
				for _, l := range strings.Split(s, "\n") {
					if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok {
						p.info[k] = v
					}
				}
			}
		}
	}
	return p, nil
}

func (p *probe) apply(res *model.RedisResult) {
	if res.Reply == "" {
		res.Reply = p.reply
	}
	if p.protect {
		res.ProtectedMode = true
	}
	if !p.protect {
		auth := !p.noAuth
		if res.AuthRequired == nil || !auth {
			res.AuthRequired = &auth
		}
	}
	if p.info != nil {
		res.Server, res.Version = "Redis", p.info["redis_version"]
		if v := p.info["valkey_version"]; v != "" {
			res.Server, res.Version = "Valkey", v
		}
		if v := p.info["server_name"]; v == "valkey" {
			res.Server = "Valkey"
		}
		res.Mode = p.info["redis_mode"]
	}
}

// Scan probes TLS and unencrypted access on host:port.
func Scan(ctx context.Context, host string, port int, o Options) (*model.RedisResult, error) {
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := &model.RedisResult{}
	var tlsErr, plainErr error
	c, err := dial(ctx, addr, o)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(c, &tls.Config{ServerName: o.SNI, InsecureSkipVerify: true, // the chain is verified by the TLS scan
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			res.ClientCertRequested = true
			return &tls.Certificate{}, nil
		}})
	tc.SetDeadline(time.Now().Add(o.Timeout))
	if err := tc.HandshakeContext(ctx); err == nil {
		res.TLS = true
		if p, err := session(tc, o); err == nil {
			p.apply(res)
		} else if res.ClientCertRequested {
			res.Error = "TLS session ended: client certificate required"
		}
	} else {
		tlsErr = err
		if res.ClientCertRequested {
			res.TLS = true // TLS 1.2 server aborted on the missing certificate
			tlsErr = nil
		}
	}
	c.Close()

	if c, err := dial(ctx, addr, o); err == nil {
		if p, err := session(c, o); err == nil {
			res.Plaintext = true
			p.apply(res)
		} else {
			plainErr = err
		}
		c.Close()
	}
	if !res.TLS && !res.Plaintext {
		return nil, fmt.Errorf("not a Redis server (TLS: %v; plain: %v)", tlsErr, plainErr)
	}
	return res, nil
}
