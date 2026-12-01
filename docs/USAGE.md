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
| `mx:example.com` | every MX host of the domain on port 25 (STARTTLS), plus an MTA-STS / TLS-RPT policy check |
| `ike://vpn.example.com`, `ipsec://…` | IKE/IPsec on UDP 500 and 4500 (NAT-T) |
| `dnssec:example.com`, `dnssec:example.com@9.9.9.9` | DNSSEC zone check through the system resolver or the given one |
| `host:53` | DNS server checks (open resolver, TCP, EDNS, DNSSEC validation, version) |
| `host:500`, `host:4500` | IKE probes |
| `host:3389` | RDP security negotiation, then TLS over RDP |
| `smb://host[:port]`, `host:445` | SMB checks |
| `kerberos://REALM@kdc[:port]`, `krb://kdc`, `host:88` | Kerberos KDC checks (realm from the target, `--krb-realm`, or the host name) |
| `snmp://host[:port]`, `host:161` | SNMP checks (UDP) |
| `openvpn://host[:port]`, `host:1194` | OpenVPN over UDP, then TCP; `openvpn+udp://` / `openvpn+tcp://` pick one transport |
| `wireguard://host[:port]`, `wg://host`, `host:51820` | WireGuard (UDP); an authenticated handshake with `--wg-config` |
| `quic://host[:port]`, `h3://host` | QUIC / HTTP/3 on UDP 443 |
| `doq://host` | DNS over QUIC on UDP 853 |
| `nts://host[:port]`, `host:4460` | NTS key establishment (TLS 1.3, ALPN `ntske/1`) |
| `ipmi://host[:port]`, `host:623` | IPMI / BMC (UDP) |
| `vnc://host[:port]`, `host:5900`–`5903` | VNC (RFB) security types |
| `mssql://host[:port]`, `sqlserver://host`, `host:1433` | SQL Server: PRELOGIN (version, encryption), TLS inside TDS, TDS 8.0 strict |
| `mongodb://host[:port]`, `host:27017` | MongoDB: TLS and unencrypted access, wire version, authentication |
| `redis://host[:port]`, `rediss://`, `valkey://`, `host:6379`, `host:6380` | Redis / Valkey: TLS and unencrypted access, client certificates, authentication |
| `radsec://host[:port]` | RADIUS over TLS (2083). A plain `host:2083` is treated as RadSec only if it requests a client certificate or speaks RADIUS/1.1, since cPanel also uses 2083 |
| `ldap://host`, `host:389`, `host:3268`, `ldaps://host`, `host:636`, `host:3269` | TLS (STARTTLS or LDAPS) plus LDAP root DSE and anonymous-bind checks |
| `10.0.0.0/28`, `10.0.0.1-20`, `10.0.0.*`, `2001:db8::1-2001:db8::ff` | ranges |

Use `--targets-file FILE` (or `-iL`) to read targets one per line (`-` reads
stdin; `#` starts a comment).

## Flags

| Flag | Default | Description |
|---|---|---|
| `-p`, `--ports` | `22,443` | `443`, `443,8443`, `8000-8010`, `common` (the most deployed TLS/SSH ports), `tls` (every TLS/STARTTLS/SSH port, ~45) or `all` (also DNS 53, Kerberos 88, SNMP UDP 161, SMB 445, IKE UDP 500/4500, IPMI UDP 623, OpenVPN 1194, VNC 5900 and WireGuard UDP 51820) |
| `--disable` / `--enable` | all enabled | comma-separated check families to skip / to run exclusively: `tls`, `ssh`, `rdp`, `ike`, `dns`, `smb`, `kerberos`, `snmp`, `openvpn`, `wireguard`, `quic`, `nts`, `ipmi`, `vnc`, `ldap`, `mssql`, `radsec`, `mongodb`, `redis`, `caa`, `dane`, `ocsp`, `crl`, `ct`, `mail`. A skipped endpoint is listed with "… checks disabled" |
| `--krb-realm` / `--krb-user` | derived / `Administrator`, then `krbtgt` | Kerberos realm and principal used for the AS-REQ probes |
| `--snmp-communities` | `public` | comma-separated SNMPv1/v2c community strings to try (read-only GetRequest for sysDescr) |
| `--wg-config` | | WireGuard client configuration (wg-quick format) for an authenticated handshake check |
| `--crtsh N` | `0` (off) | search crt.sh (CT logs) for certificates issued for each target's domain in the last N days. Opt-in because it sends the domain names to crt.sh |
| `--quic` | | also check QUIC / HTTP/3 on UDP 443 for every TLS target on port 443 |
| `--no-aia` | | do not download missing intermediates from AIA caIssuers URLs (scans and file bundles) |
| `--resolver` | system resolver | resolver for `dnssec:` targets and the CAA / TLSA lookups (`host` or `host:port`). Use a DNSSEC-validating resolver so the DNSSEC status of CAA/TLSA answers (AD bit) is meaningful |
| `--sig-expiry-warn` / `--sig-expiry-crit` | `3` / `1` | soft and hard limits, in days, for DNSSEC signature (RRSIG) expiry |
| `--protocol` | `auto` | `auto`, `tls` or `ssh`. `auto` uses SSH on 22/2222, STARTTLS on its known ports, and otherwise reads the server greeting |
| `--starttls` | `auto` | `auto` picks by port: 21 ftp, 25/587/2525 smtp, 110 pop3, 119 nntp, 143 imap, 389 ldap, 3306 mysql, 3389 rdp, 4190 sieve, 5222 xmpp, 5269 xmpp-server, 5432 postgres. Otherwise `none` or one dialect |
| `--sni` | target host | TLS server name to send |
| `--quick` | off | protocols, the preferred suite per protocol, TLS 1.3 groups and certificates only: no suite enumeration, client simulations or vulnerability probes |
| `--safe` | off | skip the intrusive probes (Heartbleed, CCS injection, ROBOT); derived checks still run |
| `--timeout` | `8s` | per-connection timeout |
| `-t`, `--threads`, `-c`, `--concurrency` | `8` | endpoints scanned in parallel (1–1024; the probes against one endpoint run sequentially) |
| `--expiry-warn` | `30` | soft limit in days: a certificate expiring sooner gets a **medium** `expiry` finding |
| `--expiry-crit` | `7` | hard limit in days: **high** finding (must be ≤ `--expiry-warn`). Expired is always **critical** |
| `--sort`, `--desc` | target order | order services by `host`, `port`, `protocol`, `grade`, `tls`, `expiry` or `severity` |
| `-f`, `--file` | | file to analyse; repeatable; `-` reads stdin |
| `--format` | `text` | `text`, `json`, `csv`, `md`, `html` or `pdf` |
| `-o`, `--out` | stdout | output file; the format is inferred from the extension |
| `--fail-on` | | exit with status 2 if any finding is at least this severe (a `change` finding of the certificate cache counts too, so `--fail-on medium` alerts on identity changes) |
| `--cache FILE` | `~/.cache/qcertchecker/certcache.json` | certificate cache location |
| `--no-cache` | | neither read nor update the cache |
| `--cache-list` | | print cached certificates and exclusions, then exit |
| `--cache-exclude P` / `--cache-unexclude P` | | add or remove a persistent exclusion pattern (adding also drops matching entries); repeatable |
| `--cache-drop P` / `--cache-clear` | | drop matching entries / all entries |
| `--lang` | `auto` | report language: `en`, `sv`, or `auto` (from `LC_ALL` / `LC_MESSAGES` / `LANG`). Translates text, Markdown, HTML and PDF labels, enum values and finding titles. Finding details stay English; JSON and CSV are always English |
| `--no-color` | | disable ANSI colours (`NO_COLOR` is also honoured) |
| `-q`, `--quiet` / `-v`, `--verbose` | | no progress output / log every probe step |
| `--web` | | start the GUI. Also: `--listen` (default `127.0.0.1:8089`), `--port` / `--web-port` (overrides the port), `--web-user`, `--web-pass` (or `QCERTCHECKER_WEB_PASS`), `--max-endpoints` (largest scan one GUI request may start, hosts × ports; default 1024, `0` = no limit); `--threads` and `--safe` set the GUI's defaults |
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

The grade is computed in three steps.

1. **From the worst finding** (ignoring trust problems):

   | Worst finding | Grade |
   |---|---|
   | critical | F |
   | high | C |
   | medium | B |
   | low (other than "no PQ key exchange") | A- |
   | none | A |

2. **Grade caps** can lower it further. They follow the SSL Labs rating guide 2009r (see REFERENCES.md):

   | Cap | Causes |
   |---|---|
   | F | SSLv2; insecure renegotiation; Heartbleed, CCS injection or ROBOT; export suites; RC4 only; DH < 1024 bits |
   | C | SSLv3; no TLS 1.2; TLS compression; RC4 or 64-bit block ciphers with TLS ≥ 1.1 |
   | B | TLS 1.0/1.1; no forward secrecy; no AEAD suites; DH < 2048 bits; incomplete chain |
   | A- | no TLS 1.3; HSTS missing or max-age < 180 days |

   Every cap that applies is listed under "Grade limited by".
3. **A+** is given to an A service that supports post-quantum key exchange and, for HTTPS, sends HSTS with max-age ≥ 180 days.

Then **T** (untrusted or self-signed chain) or **M** (hostname mismatch) replaces the grade. The grade the service would otherwise get is shown as "X if trusted".

Certificate-cache `change` findings never affect the grade.

**Vulnerability statuses**

| Status | Meaning |
|---|---|
| vulnerable / not vulnerable | the verdict |
| inconclusive | the server's reactions were ambiguous |
| not tested | safe mode, or no reliable test (Ticketbleed) |

"Method" is *probed* (an active test) or *derived* (from the protocol and cipher scan).

**Quantum readiness**

- *Key exchange* is `pq-hybrid` or `post-quantum` when the service supports
  an ML-KEM or NTRU-Prime based key exchange. That protects recorded traffic
  from future decryption ("harvest now, decrypt later").
- *Authentication* is post-quantum only when every served leaf certificate
  or host key uses ML-DSA, SLH-DSA, a composite, or an alternative-key
  hybrid.
- Following the CIRG statement of 30 Nov 2026 (see REFERENCES.md), info
  findings recommend the highest security level (ML-KEM-1024 hybrids,
  ML-DSA-87 / SLH-DSA-256) and hybrids over pure lattice schemes. A low
  finding flags pure ML-KEM without a classical hybrid.

## RDP, IKE and DNS ratings

**RDP**

| Finding | Severity | Notes |
|---|---|---|
| Standard RDP security accepted | high | RC4, no server authentication: on-path attackers can decrypt |
| NLA (CredSSP) not required | medium | pre-authentication exposure, e.g. BlueKeep CVE-2019-0708 |
| TLS checks | — | the full TLS analysis runs on the RDP certificate, which is often self-signed, giving grade T |

**IKE / IPsec**

| Finding | Severity |
|---|---|
| IKEv1 Aggressive Mode with PSK (offline PSK cracking) | high |
| Insecure transforms (DES, NULL, MD5, DH groups 1/2/22) | high |
| Weak preferred DH group | high |
| IKEv1 enabled (deprecated by RFC 9395) | medium |
| Weak transforms (3DES, SHA-1, MODP-1536, groups 23/24) | medium |
| No ML-KEM additional key exchange | low |
| ML-KEM-768 offered but not ML-KEM-1024 (CIRG advice) | info |

DH groups follow RFC 8247.

**DNS server**

| Finding | Severity |
|---|---|
| Open recursive resolver on a public address | high |
| Resolver does not validate DNSSEC | medium |
| No TCP | medium |
| No EDNS | low |
| version.bind disclosed | low |

**DNSSEC zone**

| Finding | Severity |
|---|---|
| DS does not match any DNSKEY | critical |
| Invalid signature | critical |
| Expired signature | critical |
| Signature within the hard limit | high |
| Signature within the soft limit | medium |
| Insecure algorithm (RSAMD5, DSA, ECC-GOST) or RSA < 1024 bits | high |
| RSASHA1 algorithms or RSA < 2048 bits | medium |
| No DS at the parent (island of trust) | medium |
| Nameserver issues: different SOA serials, no TCP, recursion, unreachable | medium |
| SHA-1 DS digest | low |
| NSEC3 iterations > 0 (medium above 100) | low |
| Unsigned zone | low |
| Single nameserver | low |
| NSEC zone walking | info |
| NSEC3 salt | info |

The resolver must return the zone's SOA. If it doesn't (some DNS proxies
answer only A/AAAA queries), the check reports an error instead of a false
"unsigned".

## SMB, Kerberos and chain ratings

**SMB**

| Finding | Severity |
|---|---|
| SMBv1 enabled | high |
| Signing disabled | high |
| End-of-life Windows (from the NTLM version) | high |
| Signing not required | medium |
| No SMB 3.x | medium |
| SMB 3.1.1 missing | low |
| Only AES-CCM ciphers | low |
| No 256-bit encryption | info |
| NTLM offered | info |
| Host details disclosed via NTLM | info |

**Kerberos**

| Finding | Severity |
|---|---|
| Pre-authentication not required (AS-REP roastable) | high |
| DES etypes | high |
| RC4 / 3DES etypes | medium |
| Clock skew over 5 minutes | medium |
| No AES-SHA2 (RFC 8009) etypes | info |

If the probe principal doesn't exist, etypes can't be enumerated. Use `--krb-user` with a known account.

## SNMP and OpenVPN ratings

**SNMP**

| Finding | Severity |
|---|---|
| SNMPv1 / v2c read access with a community string | high |
| Only community-based SNMP (no SNMPv3) | medium |
| SNMPv3 enabled; auth/priv algorithms can't be verified without credentials | info |
| Engine ID discloses a MAC / IP address | info |
| sysDescr disclosed | info |

SNMPv3 discovery is unauthenticated, so it can't tell whether users are set
up with MD5/SHA-1 and DES or with SHA-2 and AES. Check the agent
configuration for that.

**OpenVPN**

| Finding | Severity |
|---|---|
| Control channel answers an unauthenticated reset (no tls-auth / tls-crypt) | medium |
| No answer to the reset (consistent with tls-auth / tls-crypt) | ok |
| Data-channel ciphers not visible | info |

When the server answers, the full TLS analysis runs through the control
channel: versions, cipher suites, groups, certificate chain and
vulnerability probes. The data-channel ciphers (`data-ciphers`) are only
negotiated after authentication, so they can't be seen.

## WireGuard and QUIC ratings

**WireGuard**

| Finding | Severity |
|---|---|
| Handshake response does not authenticate (wrong server key or PSK) | high |
| No response to the configured peer | medium |
| Authenticated handshake without a preshared key | low |
| Handshake verified; PSK in use | ok |
| Silent to an unauthenticated probe (open or filtered) | info, no grade |

Without `--wg-config`, WireGuard can't be confirmed: it never answers
senders that aren't configured peers. With a configuration, the scanner
sends a real Noise_IKpsk2 handshake initiation and checks that the response
authenticates. That proves the server's static key and the preshared key.
No data packets are sent. Use a dedicated test peer: the configuration
contains that peer's private key. In the web GUI it's used for the scan only
and never stored.

The preshared key is WireGuard's only post-quantum protection, because the
handshake itself is X25519. Rosenpass can rotate post-quantum preshared keys.

**QUIC**

| Finding | Severity |
|---|---|
| Legacy Google QUIC versions | medium |
| Handshake failed | medium |
| QUIC draft versions | low |
| QUIC v2, Retry address validation | info |
| TLS checks | the TLS 1.3 handshake, key-exchange groups and certificate chain are rated like TLS |

A Version Negotiation probe lists the supported versions. Full QUIC v1
handshakes then run up to the server's Finished, one per key-exchange group
(X25519MLKEM768, X25519, P-256, P-384, P-521). Only the negotiated TLS 1.3
cipher suite is shown, because Go's TLS client can't restrict TLS 1.3
suites. No stream is opened.

## NTS and IPMI ratings

**NTS (Network Time Security, RFC 8915)**

| Finding | Severity |
|---|---|
| NTS-KE exchange failed, or no cookies issued | high |
| NTS-KE accepts TLS 1.2 or older (TLS 1.3 is required) | medium |
| Mandatory AEAD_AES_SIV_CMAC_256 not supported | medium |
| Fewer than 8 cookies | low |
| Warning record | low |
| NTP redirected to another server or port | info |
| TLS checks | the full TLS analysis, using ALPN `ntske/1` |

The scanner sends a real key-establishment request after a TLS 1.3
handshake. It reports the negotiated next protocol and AEAD algorithm, the
cookies issued and any NTP server/port negotiation. Each AEAD algorithm is
then offered on its own to list what the server accepts. No NTP time
request is sent.

**IPMI (UDP 623)**

Only the standard, unauthenticated *Get Channel Authentication
Capabilities* request is sent, as management tools and nmap's
`ipmi-version` do. No session is opened and no credentials are used.

| Finding | Severity |
|---|---|
| IPMI 2.0 enabled: RAKP lets anyone with a valid user name obtain a salted password hash for offline cracking (CVE-2013-4786; protocol design, **not tested**) | high |
| Anonymous login or null user names enabled | high |
| IPMI 1.5 auth types *none* or *straight password* | high |
| IPMI 1.5 MD2 / MD5, per-message or user-level authentication disabled | medium |
| IPMI reachable at all (keep BMCs on an isolated management network) | medium |
| BMC key (KG) not set | low |
| Check that cipher suite 0 is disabled (**not tested**, it would need an authentication attempt) | info |
| BMC vendor (from the IANA enterprise number) | info |

## VNC and LDAP ratings

**VNC (RFB, RFC 6143)**

The scanner reads the protocol version and the security types offered
before authentication. For VeNCrypt it also reads the subtype list. It
never authenticates.

| Finding | Severity |
|---|---|
| Security type None, or VeNCrypt TLSNone / X509None (no authentication) | critical |
| VNC Authentication (DES, 8-character passwords), RA2ne, Tight, Ultra, VeNCrypt Plain, Unix Login: session or password not encrypted | high |
| Anonymous TLS (type 18, VeNCrypt TLS*): encrypted, but the server isn't authenticated | medium |
| Proprietary schemes (Apple DH, MS-Logon II, RA2) | low |
| RFB 3.3 only | low |
| Certificate-authenticated TLS (VeNCrypt X509*) without weak types | ok |
| VNC exposed | info |

**LDAP**

On 389 and 3268 the root DSE is read in clear text, before STARTTLS. On
636 and 3269 it's read over TLS. The scanner also sends an anonymous simple
bind (empty name and password, RFC 4513). Nothing below the root DSE is
read, and no credentials are sent. If the root DSE doesn't advertise
StartTLS, the TLS probes are skipped.

| Finding | Severity |
|---|---|
| No StartTLS on a clear-text port | high |
| Active Directory domain/forest functional level 2008 R2 or older | medium |
| Functional level 2012 / 2012 R2 | low |
| LDAPv2, SASL DIGEST-MD5 / CRAM-MD5, SASL PLAIN/LOGIN on a clear-text port | low |
| Clear-text simple binds refused (`strongerAuthRequired`) | ok |
| Anonymous bind accepted; root DSE readable | info |
| Active Directory: verify LDAP signing and channel binding are enforced. This can't be tested without credentials | info |

## SQL Server and RadSec ratings

**SQL Server (TDS, TCP 1433)**

A PRELOGIN exchange reads the version and the server's encryption setting.
With TDS 7.x, TLS runs inside TDS PRELOGIN packets: the scanner wraps them
so the full TLS analysis works. A TLS-first handshake with ALPN `tds/8.0`
checks for TDS 8.0 *strict* encryption (SQL Server 2022+). No login is sent.

| Finding | Severity |
|---|---|
| Encryption not supported (ENCRYPT_NOT_SUP) | critical |
| Encryption not forced: only the login packet is encrypted | high |
| End-of-life version (2016 and older) | high |
| Auto-generated `SSL_Self_Signed_Fallback` certificate | high |
| SQL Server 2022+ without TDS 8.0 strict | low |
| SQL Server 2017 (support ends October 2027) | low |
| Encryption forced, or strict-only | ok |
| TDS 8.0 available but not enforced | info |

**RadSec (RADIUS over TLS, RFC 6614)**

| Finding | Severity |
|---|---|
| No client certificate requested (mutual TLS is mandatory) | high |
| TLS 1.1 or older accepted | medium |
| Client certificate required (the accepted CA names are listed) | ok |
| RADIUS/1.1 (ALPN `radius/1.1`, RFC 9765) supported | ok |
| RADIUS/1.1 not supported: MD5 authenticators remain inside the tunnel | info |

The scanner offers no client certificate and sends no RADIUS packet.

## MongoDB and Redis ratings

Both services can serve TLS and unencrypted connections on the same port.
The scanner tries both, notes whether TLS requests a client certificate, and
runs the full TLS analysis when TLS is offered.

**MongoDB** (27017)

The scanner sends the `isMaster`/`hello` handshake every driver sends (no
authentication needed) to read the wire version. It then runs an
unauthenticated `listDatabases`, keeping only whether it succeeded and the
number of databases, never their names.

| Finding | Severity |
|---|---|
| No authentication (listDatabases works anonymously) | critical |
| No TLS | high |
| End-of-life release (before 6.0) | high |
| TLS optional (also accepts unencrypted connections) | medium |
| 6.0 / 7.0 (end of life 2025 / 2026) | medium |
| Authentication required; TLS required | ok |
| Client certificates requested; wire compression offered | info |

**Redis / Valkey** (6379, 6380)

The scanner sends `PING`. Only when it answers `+PONG` without credentials
is `INFO server` read, for the version. No keys are read.

| Finding | Severity |
|---|---|
| No authentication (PING works, no client certificate) | critical |
| No TLS | high |
| Redis before 6.0 (no TLS/ACL, end of life) | high |
| TLS optional (also accepts unencrypted connections) | medium |
| No password, but a TLS client certificate is required | medium |
| TLS without client certificates (`tls-auth-clients no`) | low |
| Authentication required; TLS required | ok |
| Protected mode (refuses remote clients: no password set) | info |

## CAA and DANE ratings

These checks run automatically for host-name targets (not IP addresses) on
every service that serves a certificate: HTTPS, mail, LDAP, QUIC, SQL
Server and the others. They use the `--resolver` resolver.

**CAA (RFC 8659)**

The scanner climbs from the host name towards the root to find the relevant
CAA set. It maps the issuer of the served chain to the CA's CAA identifier
(for example Let's Encrypt to `letsencrypt.org`, DigiCert to `digicert.com`,
Google Trust Services to `pki.goog`) and checks `issue`, or `issuewild` for
wildcard certificates.

| Finding | Severity |
|---|---|
| CAA does not authorize the CA that issued the served certificate: renewal will fail there | medium |
| Unknown critical tag (CAs must refuse to issue) | medium |
| No CAA record: any CA may issue | low |
| CAA authorizes the issuing CA | ok |
| Issuer not recognised; no `iodef`; answer not DNSSEC-validated | info |

**DANE / TLSA (RFC 6698, 7671, 7672)**

The scanner queries `_port._tcp.host` and compares each record with the
served chain:
- end-entity usages (1, 3) against the leaf;
- trust-anchor usages (0, 2) against the issuers;
- selector 0/1 (full certificate / SPKI), matching type 0/1/2 (full /
  SHA-256 / SHA-512).

| Finding | Severity |
|---|---|
| No TLSA record matches the served chain: DANE clients refuse to connect | critical |
| TLSA answer not DNSSEC-validated: DANE clients ignore it | high |
| PKIX-TA/PKIX-EE usages on SMTP (unusable per RFC 7672) | medium |
| No TLSA records on a mail port (25/465/587) | low |
| A record matches | ok |
| Stale non-matching records (normal during a rollover); full-data records | info |

## Revocation and Certificate Transparency ratings

For the leaf of the first served chain (publicly or privately issued; not
self-signed). The issuer is taken from the served chain or fetched via AIA.

**OCSP (RFC 6960)**

The scanner POSTs an OCSP request to the leaf's responder. It verifies the
response signature, made either by the issuer or by a delegated responder
certificate with the OCSPSigning EKU issued by the issuer. It also checks
freshness.

| Finding | Severity |
|---|---|
| Revoked | critical |
| `unknown` status; invalid signature; expired (`nextUpdate` passed) | high |
| Must-Staple certificate (RFC 7633) without a stapled response (Firefox refuses) | high |
| Responder unreachable or error | medium |
| No `nextUpdate`; `thisUpdate` older than 4 days; response slower than 2 s | low |
| Good | ok |

**CRL (RFC 5280)**

The scanner downloads the first HTTP distribution point (up to 32 MB),
verifies the signature with the issuer, and looks up the leaf's serial.

| Finding | Severity |
|---|---|
| Serial on the CRL | critical |
| Invalid signature; expired CRL | high |
| Download failed | medium |
| Larger than 10 MB | info |
| Not on the CRL | ok |

**Certificate Transparency**

The scanner counts SCTs embedded in the certificate and delivered in the TLS
extension, and the distinct logs they come from. Chrome and Apple require 2
embedded SCTs for certificates valid up to 180 days, 3 beyond (or 2 via
TLS/OCSP). This is only checked for publicly trusted chains.

| Finding | Severity |
|---|---|
| Too few SCTs for the policy | medium |
| Certificates from several CAs logged recently (`--crtsh`) | low |
| Total logged recently (`--crtsh`); search failed | info |
| Policy met | ok |

`--disable ocsp,crl,ct` turns the respective checks off. OCSP and CRL
contact the CA's servers, as browsers do.

**Certificate chain**

| Finding | Severity |
|---|---|
| Expired intermediate | critical |
| Distrusted CA | high (and grade T) |
| Intermediate not a CA, or without keyCertSign | high |
| Path length violated | high |
| Intermediate EKU excludes serverAuth | high |
| Signature does not verify against the next certificate | high |
| Intermediate not yet valid | high |
| Missing intermediate (grade capped at B) | medium |
| Expired unused certificate (cross-sign) | medium |
| Chain order incorrect, duplicate or extraneous certificate | low |
| Intermediate expires before the leaf | low |
| Root included | info |

## Certificate cache

Every served certificate chain (one entry per key type per `host:port`),
SSH host key or certificate, and analysed file item is cached. Its next
observation is then compared with the cached copy:

| Status | Finding |
|---|---|
| new | info "seen for the first time" |
| unchanged | ok |
| renewed | info: same subject, issuer, names and key type, later expiry |
| changed | low when only content changed (key rotation, serial, signature algorithm, served chain); **medium** when the identity changed (subject, issuer, names removed, key type, SSH principals) |
| excluded | the certificate matches an exclusion pattern and is not cached |

**Patterns** are case-insensitive globs (`*`, `?`). A pattern is tried
against:
- the cache key (`host:port#tls:EC`);
- the location (`host:port`, the host, or the file name);
- the subject or its CN;
- any SAN;
- a SHA-256 fingerprint prefix of at least 8 hex digits.

To restrict a pattern to one field, prefix it with `cn=`, `san=`, `fp=`,
`host=` or `key=`. Exclusions are stored in the cache file, so the CLI and
the GUI share them.

## JSON

`--format json` emits a `ScanResult`:

```
{ tool, version, started, finished, targets[], stats{…counters…}, mail[]{domain, mx[], mtaSts…, tlsRpt, findings[]},
  services[]: { host, ip, port, service, protocol, tlsVersion, error, grade, gradeIfTrusted, gradeCaps[],
                certExpiry, certDaysLeft, duration,
                quantum: { keyExchange, authentication, pqAlgorithms[], verdict },
                findings[]: { severity, category, title, detail },
                tls: { protocols[], cipherSuites[], serverCipherOrder{}, groups[], signatureSchemes[],
                       vulnerabilities[]{id,name,cve,status,severity,active,detail},
                       simulations[]{client,protocol,cipher,group,quantum,error}, http{status,hsts,hstsMaxAge,…},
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
`ssh*` fields, `pem`, `findings` and `change` from the certificate cache).
See `internal/model/model.go`.

## Web API

| Endpoint | Purpose |
|---|---|
| `POST /api/scan` | start a scan. Body: `{targets, ports, protocol, starttls, sni, mode: "full" or "quick", timeoutSec, concurrency (1–256), expiryWarnDays, expiryCritDays, safe, noCache, disable: ["rdp","ike","dns","smb","kerberos","snmp","openvpn",…], resolver, krbRealm, krbUser, snmpCommunities: [..], wgConfig, quic, noAia, lang}`. Returns `{id}` |
| `GET /api/jobs/{id}` | `{status, done, total, log[], result}` |
| `POST /api/jobs/{id}/cancel` | cancel a running scan |
| `POST /api/files` | multipart upload: `files` parts and/or a `pem` text field; optional `expiryWarnDays`, `expiryCritDays`, `noCache`. Returns `{id, result}` |
| `GET /api/cache` | cached certificates, exclusions and the cache path |
| `POST /api/cache/{drop,exclude,unexclude,clear}` | body `{pattern}` |
| `GET /api/cache/pem?key=` | download a cached certificate |
| `GET /api/history` | list of retained jobs |
| `GET /api/download?id=&format=&lang=` | download a report. The language defaults to the job's, then to `Accept-Language` |
| `GET /api/jobs/{id}?lang=sv` | job with finding titles translated (the scan and files requests also accept `lang`) |

The GUI binds to localhost by default. If you expose it, set `--web-pass`:
anyone who can reach it can make the host scan arbitrary targets.

## Other services worth checking (roadmap)

Every item from the earlier roadmap is implemented. Suggestions are
welcome.

## Limitations

- The TLS 1.3 signature algorithms and certificates of a server that uses
  *only* a post-quantum certificate type Go cannot verify are not retrieved
  over TLS 1.3. They are still retrieved when TLS ≤1.2 is offered.
- SSH host keys are fetched with curve25519, ECDH-NIST or classic DH. A
  server that offers *only* PQ key exchange still has its algorithms rated,
  but its host keys are not retrieved.
- PKCS#12 contents are not decrypted (no password support). Extract them
  with `openssl pkcs12 -nokeys`.
- Not implemented:
  - Ticketbleed;
  - the CBC padding-oracle family (Zombie/Sleeping POODLE, GOLDENDOODLE,
    CVE-2016-2107);
  - client-initiated renegotiation;
  - DANE/TLSA;
  - CAA;
  - OCSP/CRL revocation fetching.
- Client simulations use each client's protocol versions, cipher order and
  groups with generic extensions. They approximate what the client would
  negotiate, not a byte-exact replay of its ClientHello.
