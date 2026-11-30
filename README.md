# Qcertchecker

A command-line and web tool, written in Go, that inspects the **cryptography
of TLS and SSH services** and analyses **certificate and key files**. It
reports which protocol versions, cipher suites, key-exchange groups and
signature algorithms a service accepts. It shows the certificate chain or SSH
host keys it serves, rates everything, and tells you how ready the service is
for **post-quantum cryptography** (RSA, EC, ML-KEM/ML-DSA, hybrids…).

It is built on the architecture of
[qphpscanner](https://github.com/rom/qphpscanner): the same target and port
syntax, CLI and web GUI, and report formats, and it also has zero external
dependencies. The focus here is certificates and crypto rather than PHP.

> **Authorised use only.** Scan only hosts you own or have permission to
> test. The scanner sends many TLS ClientHellos (one per accepted cipher
> suite), which some intrusion-detection systems will notice.

## Features

### TLS services (direct TLS or STARTTLS)
- **Protocol versions**: SSLv2, SSLv3, TLS 1.0, 1.1, 1.2 and 1.3. Each is
  probed with hand-built ClientHellos, so legacy protocols are detected even
  though Go's TLS stack cannot speak them.
- **Cipher-suite enumeration** per protocol, covering all ~340 IANA suites
  (NULL, export, anon, RC4, DES, 3DES, CBC, AEAD, CCM, ARIA, Camellia, GOST,
  SM4…). Each suite is described by key exchange, authentication, cipher,
  key size, MAC, forward secrecy and AEAD. It is rated
  strong / acceptable / weak / insecure, and the scanner detects whether the
  server or the client chooses the cipher order.
- The **actual ephemeral parameters** used are shown, e.g. `ECDH x25519` or
  `DH 1024 bits`, so Logjam-sized DHE groups are flagged.
- **Key-exchange groups** are listed in server preference order. This covers
  the **post-quantum hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and
  SecP384r1MLKEM1024**, pure ML-KEM, the pre-standard Kyber drafts,
  X25519/X448, the NIST and brainpool curves, and FFDHE.
- **Signature schemes** used in TLS 1.2 key exchange.
- **Session features**: secure renegotiation, compression (CRIME),
  TLS_FALLBACK_SCSV, extended master secret, session tickets, heartbeat,
  ALPN (h2/http/1.1) and OCSP stapling.
- **Certificate chains**:
  - Every distinct leaf is collected. A server that holds both an RSA and an
    ECDSA certificate shows two chains.
  - Chains are verified against the system trust store, and the hostname is
    checked.
  - The scanner flags incorrect chain order and roots included in the chain.
- **STARTTLS**: SMTP, IMAP, POP3, FTP, XMPP, LDAP and PostgreSQL. The
  dialect is chosen from the port automatically or by detecting the greeting.

### SSH services
- Banner, software version and protocol version (SSH-1 is flagged).
- Every algorithm in the server's KEXINIT is rated:
  - key exchange, including the **PQ hybrids mlkem768x25519-sha256 and
    sntrup761x25519-sha512**;
  - host keys, ciphers, MACs and compression.
- **Terrapin (CVE-2023-48795)** detection: it checks whether strict key
  exchange is in place.
- **Every host key and host certificate** is retrieved, with SHA256 and MD5
  fingerprints, key size, and the OpenSSH certificate fields (principals,
  validity, signing CA, options). The scanner runs only the first half of a
  key exchange and never attempts authentication.

### Certificate and key files
Upload them in the GUI or pass them with `-f` on the command line.
- PEM bundles, DER `.crt/.cer`, **PKCS#7 `.p7b`** (PEM or DER), CSRs, CRLs,
  DH parameters.
- Public keys and private keys: PKCS#1, PKCS#8 (also encrypted), SEC1 and
  **OpenSSH**. The key type is reported and the tool warns when a private key
  is unencrypted.
- **SSH public keys and certificates**: `*.pub`, `authorized_keys` (including
  options), `known_hosts` (including `@cert-authority`) and RFC 4716.
- PKCS#12 `.p12/.pfx` files are identified (their contents are
  password-protected).
- **PQC-aware ASN.1 parsing**: ML-DSA-44/65/87, SLH-DSA (all 12 parameter
  sets), ML-KEM, composite ML-DSA, the OQS/round-3 Dilithium and Falcon OIDs,
  and X.509 alternative-key ("catalyst") hybrid certificates. Certificates
  that Go's x509 parser rejects are still analysed straight from their ASN.1.

### Findings, grading and quantum readiness
- Each finding has a severity (critical / high / medium / low / info / ok)
  and a plain-language explanation. Examples: expired or expiring
  certificates, weak RSA/EC keys, SHA-1/MD5 signatures, a missing SAN, a
  hostname mismatch, an untrusted chain, SSLv3/TLS 1.0, RC4/3DES/NULL/export
  suites, no forward secrecy, small DH groups, Terrapin, outdated OpenSSH.
- A grade per service: **A+** means no issues plus post-quantum key
  exchange, and grades run down to **F** for critical issues.
- A **quantum-readiness summary** covers two things:
  - **Key exchange**: is it protected against harvest-now-decrypt-later?
  - **Authentication**: are the certificates or host keys post-quantum?

### Output
- **Text** with colour, **JSON**, **CSV** (one row per finding),
  **Markdown**, a self-contained **HTML** report and **PDF**.
- `--fail-on SEVERITY` exit codes for CI gating.
- **Web GUI** with:
  - a scan form, live progress and a cancel button;
  - drag-and-drop file analysis and a paste box for PEM or SSH keys;
  - history, downloads in every format, and a reference page.

## Install

```sh
git clone https://github.com/rom/qcertchecker
cd qcertchecker
make build            # → bin/qcertchecker   (Go 1.24+)
```

## Quick start

```sh
# TLS on 443 and SSH on 22 (the defaults)
qcertchecker example.com

# Specific ports, HTML report
qcertchecker -p 443,8443 -o report.html example.com

# Mail server over STARTTLS, and an SSH server
qcertchecker mail.example.com:587 ssh://git.example.org

# Fast pass: protocols, groups and certificates only
qcertchecker --quick -p common 192.0.2.0/28

# Analyse files
qcertchecker -f fullchain.pem -f ~/.ssh/known_hosts -f bundle.p7b -f id_ed25519-cert.pub

# Pipe a chain straight from openssl
openssl s_client -connect example.com:443 -showcerts </dev/null | qcertchecker -f -

# CI gate: fail on anything high or worse
qcertchecker --fail-on high --format json -o scan.json example.com

# Web GUI
qcertchecker --web        # then open http://127.0.0.1:8089/
```

See [docs/USAGE.md](docs/USAGE.md) for every flag, the target syntax, the
rating rules and the JSON schema overview.

## How it works

- **TLS**: for each protocol version the scanner sends a ClientHello offering
  every suite it has not yet seen accepted, then records the server's choice
  and repeats. This needs one connection per accepted suite plus one. It
  reads only the server's first flight: ServerHello, Certificate and
  ServerKeyExchange.
- **Groups (TLS 1.3)**: the scanner offers an empty `key_share`, so the
  server names its preferred group in a HelloRetryRequest. No ML-KEM
  arithmetic is needed to detect PQ support. For TLS 1.2 the curve comes from
  the ServerKeyExchange.
- **Certificates**: chains come from a normal crypto/tls handshake (which
  also covers TLS 1.3) and from raw TLS 1.2 hellos restricted to ECDSA, RSA
  or DSS suites.
- **SSH**: the scanner reads the server's KEXINIT. For each host-key type it
  then sends a KEXINIT limited to that type plus an ephemeral
  curve25519/ECDH/DH public value. The server's KEX reply contains the host
  key, and the connection is then closed.

## Layout

```
cmd/qcertchecker      CLI entry point and flags
internal/tlsreg       IANA cipher suites / groups / signature schemes + ratings (generated tables)
internal/tlsscan      raw ClientHello prober, SSLv2, STARTTLS, chain retrieval
internal/sshscan      SSH banner/KEXINIT/host-key prober and algorithm ratings
internal/certinfo     X.509 / CSR / CRL / key / SSH key analysis, PQC OIDs, findings
internal/certfile     file-format detection (PEM, DER, PKCS#7, PKCS#12, OpenSSH, RFC 4716…)
internal/scanner      target expansion, protocol detection, concurrency, grading
internal/report       text / JSON / CSV / Markdown / HTML / PDF writers
internal/web          web GUI (embedded assets) and JSON API
internal/target, portspec   target & port parsing (from qphpscanner)
```

## License

MIT, see [LICENSE](LICENSE).
