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
- **STARTTLS**: SMTP, IMAP, POP3, FTP, NNTP, ManageSieve, XMPP
  (client and server), LDAP, PostgreSQL, MySQL and RDP. The dialect is
  chosen from the port automatically or by detecting the greeting.
- **Ports**: about 45 well-known TLS, STARTTLS and SSH ports are named
  (HTTPS variants, SMTPS, IMAPS, POP3S, LDAPS, DNS-over-TLS, FTPS, SIPS,
  AMQPS, MQTTS, Kafka, Kubernetes, WinRM, syslog-TLS, IRC-TLS…). Select them
  with `-p common` (the most frequent) or `-p tls` (all of them).
- **Vulnerability checks**:
  - Active probes: Heartbleed (a 64-byte forged-length heartbeat; the
    response is discarded unread), OpenSSL CCS injection, ROBOT
    (Bleichenbacher padding oracle), TLS version intolerance and GREASE
    intolerance.
  - Derived from scan data: DROWN, POODLE, BEAST, CRIME, BREACH, FREAK,
    Logjam, Sweet32, RC4, LUCKY13, Raccoon, insecure renegotiation and
    downgrade protection.
  - `--safe` skips the three intrusive probes.
- **Client handshake simulations** show what Chrome, Firefox, Safari, Go,
  OpenSSL 3.5 / 1.1.1, Java 21 / 8, Android 4.4, IE 11 / Windows 7 and
  IE 6/8 on Windows XP would negotiate: protocol, cipher, and whether the
  key exchange is post-quantum.
- **HTTP security headers** on HTTPS ports: HSTS (max-age,
  includeSubDomains, preload), compression (BREACH), HPKP.

### RDP, IKE/IPsec and DNS/DNSSEC
Each family can be switched off with `--disable rdp,ike,dns` or selected
exclusively with `--enable`. The GUI has checkboxes for the same.
- **RDP** (TCP 3389): probes which security layers the server accepts
  (standard RDP security, TLS, CredSSP/NLA, CredSSP with early user auth,
  RDSTLS). It flags legacy RDP security (RC4, no server authentication) and
  NLA not being required. The full TLS analysis then runs on the RDP
  certificate.
- **IKE / IPsec VPN** (UDP 500, and 4500 with NAT-T framing; target
  `ike://host`):
  - IKEv2 IKE_SA_INIT probes enumerate every accepted encryption, PRF,
    integrity and DH transform, the preferred DH group, and **ML-KEM
    additional key exchanges** (RFC 9370, post-quantum).
  - Also reported: cookies, fragmentation, IKE_INTERMEDIATE, CERTREQ CA
    count and Vendor IDs.
  - Legacy **IKEv1** Main Mode and **Aggressive Mode with a pre-shared
    key** are detected; the latter's PSK hash can be cracked offline.
  - No IKE SA is completed.
- **DNS servers** (port 53, UDP and TCP): open recursive resolver
  (amplification), DNSSEC validation (dnssec-failed.org must SERVFAIL),
  TCP and EDNS support, `version.bind` disclosure.
- **DNSSEC zones** (`dnssec:example.com`, or `dnssec:example.com@resolver`):
  - The DS → DNSKEY → RRSIG chain is **verified cryptographically** (RSA,
    ECDSA P-256/P-384, Ed25519).
  - **Signature expiry** is checked with its own soft/hard limits
    (`--sig-expiry-warn` / `--sig-expiry-crit`, defaults 3 and 1 days).
  - Algorithms and key sizes are rated per RFC 8624, as are DS digest
    types, NSEC zone walking and NSEC3 iterations/salt (RFC 9276).
  - Each nameserver is checked for UDP/TCP reachability, SOA-serial
    consistency and recursion.

### SMB and Kerberos
Switch these off with `--disable smb,kerberos`.
- **SMB** (TCP 445, or `smb://host`):
  - Probes SMB 1 and each SMB 2/3 dialect, and reports whether signing is
    enabled or required and whether encryption is available.
  - SMB 3.1.1: the encryption ciphers, signing algorithms, pre-auth
    integrity and compression the server negotiates.
  - Reads the authentication mechanisms the server advertises.
  - An anonymous NTLM challenge reveals the computer name, domain and OS
    version.
  - Flags SMBv1, signing that isn't required (NTLM relay), missing SMB 3,
    and end-of-life Windows.
  - No session is established and no credentials are sent.
- **Kerberos** (TCP/UDP 88, or `kerberos://REALM@kdc`):
  - Unauthenticated AS-REQs reveal which encryption types the KDC accepts
    for a principal (DES and RC4 are flagged), plus the etypes and salt in
    the pre-auth hint.
  - Flags principals that don't require pre-authentication (**AS-REP
    roastable**) and clock skew over 5 minutes.
  - The realm comes from `--krb-realm`, the target, or the host name. A
    wrong-realm reply is followed automatically.

### SNMP and OpenVPN
Switch these off with `--disable snmp,openvpn`.
- **SNMP** (UDP 161, or `snmp://host`):
  - An unauthenticated SNMPv3 discovery returns the engine ID (vendor, and
    often a MAC or IP address), boots and uptime.
  - SNMPv1 and v2c GetRequests for sysDescr test whether `public`, or the
    communities given with `--snmp-communities`, grant read access.
  - Flags readable communities (clear text) and missing SNMPv3. Nothing is
    ever written.
- **OpenVPN** (UDP/TCP 1194, or `openvpn://host`, `openvpn+tcp://host`):
  - Sends an unauthenticated hard-reset. A server using tls-auth or
    tls-crypt drops it; one that answers is flagged, because anyone can
    reach its TLS stack.
  - When it answers, TLS is carried through the control channel (packet
    IDs and ACKs), so the full TLS analysis runs: versions, cipher suites,
    groups, certificate chain and vulnerabilities. No VPN session is set
    up.

### WireGuard and QUIC
Switch these off with `--disable wireguard,quic`.
- **WireGuard** (UDP 51820, or `wireguard://host`):
  - WireGuard never answers senders that aren't configured peers. Without
    credentials the scan can only tell a closed port (ICMP unreachable)
    from an open or filtered one.
  - With `--wg-config peer.conf` (wg-quick format, ideally a dedicated
    test peer) the scanner performs a real Noise_IKpsk2 handshake
    initiation and verifies the response. That proves the server's key
    and the preshared key.
  - Flags a missing preshared key: it is WireGuard's only post-quantum
    protection.
- **QUIC / HTTP/3** (UDP 443, `quic://host`, `h3://host`; `doq://host` for
  DNS over QUIC on 853; `--quic` adds UDP 443 to every TLS target on 443):
  - Version negotiation lists QUIC v1, v2, drafts and legacy Google QUIC.
  - Real QUIC v1 handshakes (RFC 9000/9001) with TLS 1.3 test each
    key-exchange group, including X25519MLKEM768.
  - The certificate chain is analysed like a TLS chain. ALPN, Retry and
    the server's transport parameters are reported.

### NTS and IPMI
Switch these off with `--disable nts,ipmi`.
- **NTS** (Network Time Security key establishment, TCP 4460, or
  `nts://host`):
  - Full TLS analysis with ALPN `ntske/1`. NTS-KE must be TLS 1.3 only.
  - A real NTS-KE request reports the next protocol (NTPv4), the
    negotiated and accepted AEAD algorithms (AES-SIV-CMAC-256 is
    mandatory), the cookies issued, and any NTP server/port redirect.
- **IPMI** (BMCs such as iDRAC, iLO and Supermicro; UDP 623, or
  `ipmi://host`):
  - Only the standard, unauthenticated *Get Channel Authentication
    Capabilities* request is sent. It reports the IPMI 1.5 / 2.0 support
    and the authentication types the BMC advertises.
  - Flags anonymous login, null user names, IPMI 1.5 *none*/password
    authentication, per-message authentication being off, and an unset
    BMC key.
  - IPMI 2.0's RAKP password-hash exposure (CVE-2013-4786) and cipher
    suite 0 are reported as advisories. They are never attempted.

### VNC and LDAP
Switch these off with `--disable vnc,ldap`.
- **VNC** (TCP 5900–5903, or `vnc://host`):
  - Reads the RFB version and the security types offered before login,
    including the VeNCrypt subtypes.
  - Flags no authentication, classic DES-based VNC auth and unencrypted
    sessions, and anonymous TLS (open to a man in the middle).
  - Never logs in.
- **LDAP** (389/3268 with STARTTLS, 636/3269 LDAPS):
  - Besides the TLS analysis, an anonymous root DSE read reports the LDAP
    versions, SASL mechanisms and StartTLS support. For Active Directory
    it also reports the domain, forest and DC functional levels.
  - An anonymous bind shows whether clear-text simple binds are refused.
  - Flags a missing StartTLS, LDAPv2, weak SASL mechanisms and old AD
    functional levels.
  - It reminds you to verify LDAP signing and channel binding, which
    can't be tested without credentials.

### SQL Server and RadSec
Switch these off with `--disable mssql,radsec`.
- **SQL Server** (TCP 1433, or `mssql://host`):
  - PRELOGIN reveals the version and whether encryption is not supported,
    login-only or forced.
  - TLS is analysed through the TDS packets it travels in, and TDS 8.0
    *strict* (TLS-first) support is tested.
  - Flags unforced encryption, end-of-life versions and the auto-generated
    fallback certificate.
- **RadSec** (RADIUS over TLS, TCP 2083, or `radsec://host`):
  - Full TLS analysis.
  - Checks that a client certificate is required (and lists the accepted
    CAs) and whether RADIUS/1.1 (RFC 9765) is supported.

### Revocation, CT policy and the last 90 days of issuance in CT logs
qcertchecker --crtsh 90 www.example.com

# Mail server with DANE and CAA (via a validating resolver)
qcertchecker --resolver 9.9.9.9 mx:example.com

# MongoDB and Redis
Switch these off with `--disable mongodb,redis`.
- **MongoDB** (TCP 27017, or `mongodb://host`):
  - Checks whether the port requires TLS, offers it optionally, or only
    speaks clear text, and whether TLS asks for client certificates. The
    full TLS analysis runs when TLS is offered.
  - The driver handshake gives the release.
  - An anonymous `listDatabases` shows whether authentication is
    enforced. Only the outcome and the count are kept.
- **Redis / Valkey** (TCP 6379/6380, or `redis://host`, `rediss://host`):
  - The same TLS, unencrypted and client-certificate checks.
  - `PING` shows whether a password is required, or whether the server is
    in protected mode. Without auth, `INFO server` gives the version. No
    keys are read.

### CAA and DANE
For host-name targets, every certificate-bearing service is also checked
against DNS. Switch these checks off with `--disable caa,dane`.
- **CAA:** finds the relevant CAA set (RFC 8659 tree climbing) and checks
  that it authorizes the CA that issued the served certificate (`issue`,
  or `issuewild` for wildcards). Also flags a missing CAA, unknown critical
  tags, no `iodef`, and answers that aren't DNSSEC-validated.
- **DANE/TLSA:** looks up `_port._tcp.host` and matches every record
  against the served chain. Flags TLSA that doesn't match (DANE clients
  refuse to connect), TLSA without DNSSEC, PKIX usages on SMTP, and
  missing DANE on mail ports.
- Use `--resolver` with a validating resolver so the DNSSEC status is
  meaningful.

### Revocation and Certificate Transparency
Switch these off with `--disable ocsp,crl,ct`.
- **OCSP:** a live query to the leaf's responder. It reports good, revoked
  or unknown, verifies the response signature (issuer or delegated
  responder), and checks freshness and response time. It also flags OCSP
  Must-Staple certificates served without a stapled response.
- **CRL:** downloads the CRL, verifies its signature and expiry, and
  checks whether the serial is listed.
- **CT:** SCTs embedded in the certificate or delivered in TLS, compared
  with the Chrome/Apple policy (2 or 3 SCTs depending on lifetime).
  - `--crtsh 90` also lists the certificates logged for the domain in the
    last 90 days, by issuer, to spot unexpected issuance. This is opt-in,
    because it sends the domain to crt.sh.

### Intermediate certificates
Served chains and uploaded bundles are both analysed:
- **Missing intermediates** are detected and, like browsers do, fetched
  from the certificate's AIA caIssuers URL to confirm the fix. They are
  shown in the report. `--no-aia` turns the download off.
- **Problems with intermediates**:
  - expired or not-yet-valid intermediates, or ones expiring before the
    leaf;
  - not a CA (no `CA:TRUE`), or no keyCertSign;
  - path-length violations;
  - an EKU that excludes serverAuth;
  - signatures that don't verify (e.g. a re-keyed CA);
  - wrong order, duplicates, extraneous certificates, expired cross-signs;
  - distrusted CAs (WoSign, StartCom, TrustCor, Camerfirma, Entrust after
    Nov 2024, Chunghwa and NetLock after Aug 2025, …).
- A missing intermediate caps the grade at B, as SSL Labs does.

### E-mail domains
- An `mx:example.com` target scans every MX host on port 25 with STARTTLS,
  in the spirit of CheckTLS's receiver test.
- It also checks the domain's MTA-STS policy (RFC 8461): the TXT record,
  the HTTPS policy fetch, the mode, and whether every MX matches the policy.
- It checks for TLS-RPT (RFC 8460) too.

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

### Certificate cache and change detection
- Every certificate, SSH host key and analysed file item is recorded in a
  local cache (`~/.cache/qcertchecker/certcache.json`, with the PEM). The
  CLI and the GUI share it.
- On each check, every certificate is compared with its cached copy and
  reported as **new**, **unchanged**, **renewed** (same identity, later
  expiry) or **changed**. The change report names the exact fields that
  differ: subject, issuer, names added or removed, key algorithm or size,
  key rotation, signature algorithm, serial, validity, served chain, SSH
  principals. A history of earlier versions is kept.
- **Exclude** certificates from caching with patterns
  (`--cache-exclude '*.lab.example.com'`, `fp=AB12CD34`, `cn=test*`,
  `host:port`…). **Drop** entries with `--cache-drop` or `--cache-clear`,
  list them with `--cache-list`, or manage everything in the GUI's Cache
  tab. Private keys are never cached.

### Findings, grading and quantum readiness
- Each finding has a severity (critical / high / medium / low / info / ok)
  and a plain-language explanation. Examples: weak RSA/EC keys, SHA-1/MD5
  signatures, **wildcard certificates** (low; medium when malformed or
  overly broad), a missing SAN, a hostname mismatch, an untrusted or
  incomplete chain, Must-Staple without stapling, SSLv3/TLS 1.0,
  RC4/3DES/NULL/export suites, no forward secrecy or AEAD, small DH groups,
  SHA-1 handshake signatures, missing HSTS, modern clients unable to
  connect, Terrapin, outdated OpenSSH.
- **Certificate expiry is a separate check** with a configurable soft limit
  (`--expiry-warn`, default 30 days, medium) and hard limit
  (`--expiry-crit`, default 7 days, high). Expired is always critical.
  It applies to served chains, SSH certificates and files, and also appears
  as "cert days left" per service.
- A grade per service, modelled on SSL Labs' rating guide: the
  severity-based grade, lowered by **grade caps**, each of which is
  explained in the report.
  - **A+** requires post-quantum key exchange and, for HTTPS, HSTS of at
    least 180 days.
  - **T** means the chain is untrusted and **M** means the name doesn't
    match. Both show the grade the service would otherwise get.
- A **quantum-readiness summary** covers two things:
  - **Key exchange**: is it protected against harvest-now-decrypt-later?
  - **Authentication**: are the certificates or host keys post-quantum?

### Output
- **Text** with colour, **JSON**, **CSV** (one row per finding),
  **Markdown**, a self-contained **HTML** report and **PDF**.
- `--fail-on SEVERITY` exit codes for CI gating.
- **Counters** in every summary: services per protocol, services accepting
  each TLS version, the newest version per service, grades, PQ key
  exchange, vulnerable services, and expired or expiring certificates.
  Each host header shows its newest TLS version.
- **Sorting**: `--sort host|port|protocol|grade|tls|expiry|severity` with
  `--desc`. Every table in the GUI and in the HTML report sorts by clicking
  its column headers, ascending or descending.
- **Parallelism**: `-t/--threads` (or the GUI's "Parallel scans" field) sets
  how many endpoints are scanned at once.
- **Languages**: English and **Swedish** (`--lang sv`; `auto` follows
  `LC_ALL` / `LC_MESSAGES` / `LANG`). Report labels, enum values and
  finding titles are translated; finding details stay in English. JSON and
  CSV stay English for machine use. Adding a language means adding a
  catalog (`internal/i18n`, plus the GUI catalog in `app.js`).
- **Web GUI** with:
  - a scan form with live progress and a cancel button;
  - drag-and-drop file analysis and a paste box for PEM or SSH keys;
  - history, downloads in every format, a certificate cache manager and a
    reference page.
  - **Clickable counter tiles**: click "TLS 1.3", "vulnerable", "expiring
    soon", a grade, etc. to filter the results to the matching services;
    click again to clear.
  - **Colour themes**: System, Light, Dark, Spring, Autumn, Sky, Desert,
    Green console, Amber console, High contrast.
  - **Languages**: English and Swedish (Svenska), auto-detected from the
    browser and switchable at any time.
  - Choose its port with `--port`.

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

# Every known TLS/STARTTLS/SSH port, 32 parallel workers, worst grades first
qcertchecker -p tls -t 32 --sort grade --desc 192.0.2.0/28

# Mail domain: MX hosts over STARTTLS + MTA-STS / TLS-RPT
qcertchecker mx:example.com

# File server and domain controller
qcertchecker smb://fs.corp.example kerberos://CORP.EXAMPLE@dc1.corp.example

# HTTP/3 next to HTTPS, and a WireGuard server checked with a test peer
qcertchecker --quic www.example.com:443
qcertchecker --wg-config test-peer.conf wireguard://vpn.example.com

# VNC desktop and a domain controller (STARTTLS, LDAPS and global catalog)
qcertchecker vnc://desk01.example
qcertchecker -p 389,636,3268 dc1.corp.example

# Revocation, CT policy and the last 90 days of issuance in CT logs
qcertchecker --crtsh 90 www.example.com

# Mail server with DANE and CAA (via a validating resolver)
qcertchecker --resolver 9.9.9.9 mx:example.com

# MongoDB and Redis
qcertchecker mongodb://db01.example redis://cache01.example:6380

# SQL Server and a RADIUS/TLS server
qcertchecker mssql://db01.corp.example radsec://radius.example.org

# Time server (NTS) and a server's BMC
qcertchecker nts://time.cloudflare.com ipmi://bmc01.mgmt.example

# Switch (SNMP with extra communities) and an OpenVPN server
qcertchecker --snmp-communities public,private snmp://sw1.example.com openvpn://vpn.example.com

# VPN gateway, DNSSEC zone, a nameserver and an RDP host
qcertchecker ike://vpn.example.com dnssec:example.com ns1.example.com:53 rdp.example.com:3389

# Every known port (TCP + UDP 53/500/4500) but without IKE and DNS checks
qcertchecker -p all --disable ike,dns 192.0.2.0/28

# Stricter expiry limits; skip intrusive probes
qcertchecker --expiry-warn 45 --expiry-crit 14 --safe example.com

# Certificate cache: list, exclude, drop
qcertchecker --cache-list
qcertchecker --cache-exclude '*.lab.example.com' --cache-drop fp=AB12CD34

# Web GUI on another port
qcertchecker --web --port 9000   # then open http://127.0.0.1:9000/
```

See [docs/USAGE.md](docs/USAGE.md) for every flag, the target syntax, the
rating rules and the JSON schema overview. See
[docs/REFERENCES.md](docs/REFERENCES.md) for the standards, research and
tools behind each check, including the CIRG statement on lattice
cryptography that shapes the post-quantum advice.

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
- **Vulnerability probes** reuse the raw handshake: after the server's
  first flight they send one deliberately malformed message (a heartbeat
  with a forged length, an early ChangeCipherSpec, or ClientKeyExchanges
  with valid and invalid RSA padding). They then compare the server's
  reactions, and never store returned data.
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
internal/scanner      target expansion, protocol detection, concurrency, grading, mail policy
internal/certcache    certificate cache, change detection, exclusions
internal/rdpscan      RDP security-layer negotiation probe
internal/ikescan      IKEv2/IKEv1 responder probe (UDP 500/4500), transform enumeration
internal/dnsscan      DNS wire client, DNS server checks, DNSSEC chain validation
internal/smbscan      SMB 1/2/3 negotiation, signing/encryption, NTLM challenge info
internal/krbscan      Kerberos AS-REQ probes: etypes, pre-auth, clock skew
internal/snmpscan     SNMPv3 engine discovery, SNMPv1/v2c community checks
internal/ovpnscan     OpenVPN control channel: reset probe, TLS tunnelled over it
internal/wgscan       WireGuard: Noise_IKpsk2 handshake initiation and response check
internal/quicscan     QUIC v1 packet protection, version negotiation, handshakes via crypto/tls
internal/ntsscan      NTS-KE (RFC 8915) request/response over TLS 1.3
internal/ipmiscan     IPMI Get Channel Authentication Capabilities (RMCP, UDP 623)
internal/vncscan      VNC (RFB) version and security types, VeNCrypt subtypes
internal/ldapscan     LDAP root DSE and anonymous bind (minimal BER client)
internal/mssqlscan    SQL Server PRELOGIN, TLS wrapped in TDS packets, TDS 8.0 probe
internal/radsecscan   RadSec client-certificate requirement and RADIUS/1.1 (ALPN)
internal/mongoscan    MongoDB wire protocol (OP_QUERY/OP_MSG, minimal BSON): TLS, hello, auth
internal/redisscan    Redis/Valkey RESP: TLS, client certificates, PING/INFO
internal/pkicheck     OCSP client (RFC 6960), CRL check, SCT/CT policy, crt.sh search
internal/xcrypto      BLAKE2s, HMAC-BLAKE2s, ChaCha20-Poly1305 (not in the Go standard library)
internal/chaincheck   chain analysis: missing intermediates (AIA), intermediate problems
internal/i18n         translation catalogs (English, Swedish)
internal/report       text / JSON / CSV / Markdown / HTML / PDF writers
internal/web          web GUI (embedded assets) and JSON API
internal/target, portspec   target & port parsing (from qphpscanner)
```

## License

MIT, see [LICENSE](LICENSE).
