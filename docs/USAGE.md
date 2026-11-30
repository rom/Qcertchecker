# qcertchecker usage

```
qcertchecker [flags] TARGET...          scan services
qcertchecker -f FILE [-f FILE...]       analyse certificate / key files
qcertchecker --web                      start the web GUI
```

Flags may appear before or after targets.

## Targets

| Form | Meaning |
|---|---|
| `example.com` | the host on the selected ports (default 22, 443) |
| `example.com:8443` | that port only (port lists and ranges work: `host:443,8443`) |
| `[2001:db8::1]:443` | IPv6 with a port |
| `https://example.com/path` | port 443 (or the URL's port) |
| `ssh://host`, `sftp://host` | SSH on 22 (or the URL's port) |
| `smtp://host`, `smtps://`, `imaps://`, `pop3s://`, `ldaps://` | the scheme's default port |
| `10.0.0.0/28`, `10.0.0.1-20`, `10.0.0.*`, `2001:db8::1-2001:db8::ff` | ranges |

Use `--targets-file FILE` (or `-iL`) to read targets one per line (`-` reads
stdin; `#` starts a comment).

## Flags

| Flag | Default | Description |
|---|---|---|
| `-p`, `--ports` | `22,443` | `443`, `443,8443`, `8000-8010`, or `common` (21,22,25,110,143,389,443,465,587,636,853,989,990,993,995,1443,2222,3389,5222,5432,5671,6443,8443,9443) |
| `--protocol` | `auto` | `auto`, `tls` or `ssh`. `auto` uses SSH on 22/2222, STARTTLS on its known ports, and otherwise reads the server greeting |
| `--starttls` | `auto` | `auto` (by port: 21 ftp, 25/587 smtp, 110 pop3, 143 imap, 389 ldap, 5222 xmpp, 5432 postgres), `none`, or one of `smtp imap pop3 ftp xmpp ldap postgres` |
| `--sni` | target host | TLS server name to send, useful when scanning by IP |
| `--quick` | off | skip enumerating every suite: protocols, the preferred suite per protocol, TLS 1.3 groups and certificates only |
| `--timeout` | `8s` | per-connection timeout |
| `-c`, `--concurrency` | `8` | endpoints scanned in parallel (the probes against one endpoint run sequentially) |
| `-f`, `--file` | | file to analyse; repeatable; `-` reads stdin |
| `--format` | `text` | `text`, `json`, `csv`, `md`, `html` or `pdf` |
| `-o`, `--out` | stdout | output file; the format is inferred from the extension |
| `--fail-on` | | exit with status 2 if any finding is at least this severe |
| `--no-color` | | disable ANSI colours (`NO_COLOR` is also honoured) |
| `-q`, `--quiet` / `-v`, `--verbose` | | no progress output / log every probe step |
| `--web` | | start the GUI; `--listen` (default `127.0.0.1:8089`), `--web-user`, `--web-pass` (or `QCERTCHECKER_WEB_PASS`) |
| `--version` | | print the version |

Exit codes: `0` success, `1` usage or runtime error, `2` `--fail-on`
threshold reached.

## Ratings

**Cipher suites**

| Rating | Meaning |
|---|---|
| strong | forward-secret AEAD |
| acceptable | forward-secret CBC, CCM-8 or GOST |
| weak | no forward secrecy, 3DES or IDEA (64-bit block), or HMAC-MD5 |
| insecure | NULL, anonymous, export, RC4, DES, RC2, or SSLv2 |

**Groups**

| Rating | Meaning |
|---|---|
| strong | at least 128-bit classical security, or post-quantum |
| acceptable | 112–127 bits |
| insecure | under 100 bits |

The quantum column reads `post-quantum`, `pq-hybrid` or `quantum-vulnerable`.

**Grades**

| Grade | Worst finding |
|---|---|
| F | critical |
| C | high |
| B | medium |
| A- | low (other than "no PQ key exchange") |
| A | none |
| A+ | none, and post-quantum key exchange is supported |

**Quantum readiness**

- *Key exchange* is `pq-hybrid` or `post-quantum` when the service supports
  an ML-KEM or NTRU-Prime based key exchange. That protects recorded traffic
  from future decryption ("harvest now, decrypt later").
- *Authentication* is post-quantum only when every served leaf certificate
  or host key uses ML-DSA, SLH-DSA, a composite, or an alternative-key
  hybrid.

## JSON

`--format json` emits a `ScanResult`:

```
{ tool, version, started, finished, targets[],
  services[]: { host, ip, port, protocol, error, grade, duration,
                quantum: { keyExchange, authentication, pqAlgorithms[], verdict },
                findings[]: { severity, category, title, detail },
                tls: { protocols[], cipherSuites[], serverCipherOrder{}, groups[], signatureSchemes[],
                       alpn[], secureRenegotiation, compression, fallbackScsv, extendedMasterSecret,
                       sessionTicket, heartbeat, ocspStapled, chains[][], chainTrusted, chainError, hostnameMatch },
                ssh: { banner, software, protoVersion, kexAlgorithms[], hostKeyAlgorithms[], ciphers[], macs[],
                       compression[], strictKex, hostKeys[], hostKeyErrors[] } },
  files[]: { name, size, format, items[], errors[] } }
```

Certificates, keys and SSH keys share one `CertInfo` shape (`kind`,
`subject`, `issuer`, `sans`, `notBefore`, `notAfter`, `daysLeft`,
`keyAlgorithm`, `keyFamily`, `keyBits`, `curve`, `securityBits`,
`keyQuantum`, `signatureAlgorithm`, `sigQuantum`, the fingerprints, the
`ssh*` fields, `pem` and `findings`). See `internal/model/model.go`.

## Web API

| Endpoint | Purpose |
|---|---|
| `POST /api/scan` | start a scan. Body: `{targets, ports, protocol, starttls, sni, mode: "full" or "quick", timeoutSec}`. Returns `{id}` |
| `GET /api/jobs/{id}` | `{status, done, total, log[], result}` |
| `POST /api/jobs/{id}/cancel` | cancel a running scan |
| `POST /api/files` | multipart upload: `files` parts and/or a `pem` text field. Returns `{id, result}` |
| `GET /api/history` | list of retained jobs |
| `GET /api/download?id=&format=` | download a report |

The GUI binds to localhost by default. If you expose it, set `--web-pass`:
anyone who can reach it can make the host scan arbitrary targets.

## Limitations

- The TLS 1.3 signature algorithms and certificates of a server that uses
  *only* a post-quantum certificate type Go cannot verify are not retrieved
  over TLS 1.3. They are still retrieved when TLS ≤1.2 is offered.
- SSH host keys are fetched with curve25519, ECDH-NIST or classic DH. A
  server that offers *only* PQ key exchange still has its algorithms rated,
  but its host keys are not retrieved.
- PKCS#12 contents are not decrypted (no password support). Extract them
  with `openssl pkcs12 -nokeys`.
- Heartbleed, ROBOT and other active vulnerability tests are deliberately
  not performed.
