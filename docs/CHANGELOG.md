# Changelog

## Unreleased

### Added
- **Revocation checks:** a live OCSP query with signature (issuer or
  delegated responder) and freshness checks, Must-Staple without stapling,
  and a CRL download with signature, expiry and serial lookup.
- **Certificate Transparency:** embedded and TLS-delivered SCTs against the
  Chrome/Apple policy. `--crtsh N` (opt-in) searches crt.sh for recent
  issuance for the domain.
- **CAA checks** for host-name targets: relevant CAA set (tree climbing),
  whether it authorizes the CA that issued the served certificate
  (`issue`/`issuewild`), unknown critical tags, `iodef`, DNSSEC status.
- **DANE/TLSA checks**: `_port._tcp.host` TLSA records matched against
  the served chain (all usages, selectors and matching types), DNSSEC
  status, SMTP rules (RFC 7672), missing DANE on mail ports.
- **MongoDB checks** (TCP 27017, `mongodb://`): required/optional TLS,
  client-certificate request, release from the wire version, anonymous
  listDatabases (count only); full TLS analysis when TLS is offered.
- **Redis / Valkey checks** (TCP 6379/6380, `redis://`, `rediss://`):
  required/optional TLS, client certificates, PING authentication,
  protected mode, version via INFO only when no auth is needed.
- **SQL Server checks** (TCP 1433, `mssql://`): PRELOGIN version and
  encryption mode; TLS analysed inside TDS packets; TDS 8.0 strict probe;
  flags unforced encryption, end-of-life versions and the fallback
  certificate.
- **RadSec checks** (TCP 2083, `radsec://`): client-certificate
  requirement with accepted CAs, RADIUS/1.1 (ALPN) support, TLS ≥ 1.2.
- **VNC checks** (TCP 5900–5903, `vnc://`): RFB version, security types
  and VeNCrypt subtypes, rated from no authentication to
  certificate-authenticated TLS. Never authenticates.
- **LDAP checks** (389/3268 STARTTLS, 636/3269 LDAPS): anonymous root DSE
  (versions, SASL mechanisms, StartTLS, AD functional levels) and the
  anonymous-bind result, alongside the TLS analysis. Port 3268 is added as
  LDAP STARTTLS.
- **NTS checks** (TCP 4460, `nts://`): TLS analysis with ALPN `ntske/1`,
  plus a real NTS-KE request (next protocol, negotiated and accepted AEAD
  algorithms, cookies, NTP server/port). Flags TLS < 1.3, a missing
  AES-SIV-CMAC-256, and too few cookies.
- **IPMI checks** (UDP 623, `ipmi://`): the unauthenticated Get Channel
  Authentication Capabilities request (IPMI versions, auth types,
  anonymous/null users, per-message auth, KG, vendor). RAKP hash
  exposure and cipher suite 0 are advisories, not attempted.
- `tlsscan.Options.ALPN` offers an ALPN in every probe, for services that
  require one.
- **WireGuard checks** (UDP 51820, `wireguard://`): closed vs. open/filtered
  without credentials. With `--wg-config`, an authenticated Noise_IKpsk2
  handshake check that verifies the server key and the preshared key, and
  flags a missing PSK (post-quantum).
- **QUIC checks** (`quic://`, `h3://`, `doq://`, `--quic`): version
  negotiation, real QUIC v1 handshakes with TLS 1.3, key-exchange groups
  including X25519MLKEM768, certificate chain, ALPN, Retry and transport
  parameters.
- `internal/xcrypto`: BLAKE2s and ChaCha20-Poly1305, tested against
  reference vectors.
- `--max-endpoints` sets the web GUI's per-scan endpoint limit (default 1024,
  `0` = no limit). The error now shows hosts × ports and how to proceed.
- **SNMP checks** (UDP 161, `snmp://`): SNMPv3 engine discovery (vendor,
  MAC/IP in the engine ID, boots, uptime) and SNMPv1/v2c community probes
  (`--snmp-communities`, default `public`).
- **OpenVPN checks** (UDP/TCP 1194, `openvpn://`, `openvpn+tcp://`):
  tls-auth/tls-crypt detection with an unauthenticated reset, and the full
  TLS analysis tunnelled through the control channel when the server
  answers.
- **SMB checks** (TCP 445, `smb://`):
  - SMB 1 and per-dialect SMB 2/3 probes;
  - signing enabled/required, encryption, and SMB 3.1.1 ciphers, signing
    algorithms and compression;
  - SPNEGO authentication mechanisms, and anonymous NTLM host/domain/OS
    disclosure.
- **Kerberos checks** (TCP/UDP 88, `kerberos://REALM@kdc`): accepted
  encryption types, pre-auth etypes and salt, AS-REP roastable
  principals, clock skew, automatic realm correction.
  `--krb-realm` / `--krb-user`.
- **Chain analysis** for served chains and file bundles:
  - missing intermediates (fetched via AIA; `--no-aia` to disable);
  - intermediate problems: expiry, CA flag, keyCertSign, path length,
    EKU, signature;
  - order, duplicates, extraneous certificates, expired cross-signs,
    distrusted CAs.
- **Internationalisation**:
  - English and Swedish for the web GUI and for the text, Markdown, HTML
    and PDF reports.
  - `--lang en|sv|auto`, and a `lang` parameter on the web API.
  - Finding titles are translated; details stay English.
- **Clickable counter tiles** in the GUI filter results, e.g. TLS 1.3,
  vulnerable, expiring soon, grade B.
- **Colour themes** in the GUI: System, Light, Dark, Spring, Autumn, Sky,
  Desert, Green console, Amber console, High contrast.
- **RDP** checks: security-layer negotiation (standard RDP security, TLS,
  CredSSP/NLA, RDSTLS) followed by TLS analysis of the RDP certificate.
- **IKE/IPsec** checks (UDP 500/4500):
  - IKEv2 transform enumeration, preferred DH group, ML-KEM additional
    key exchanges (RFC 9370), fragmentation/intermediate/CERTREQ/Vendor
    IDs.
  - IKEv1 Main and Aggressive Mode detection, including PSK.
- **DNS server** checks (open resolver, DNSSEC validation, TCP/EDNS,
  version) and **DNSSEC zone** checks (`dnssec:zone`):
  - cryptographic DS→DNSKEY→RRSIG validation;
  - RRSIG expiry with its own limits;
  - RFC 8624 algorithm and RFC 9276 NSEC3 checks;
  - nameserver consistency.
- `--enable` / `--disable` per check family (tls, ssh, rdp, ike, dns,
  mail), `--resolver`, `--sig-expiry-warn` / `--sig-expiry-crit`, port
  keyword `all`, targets `ike://host` and `dnssec:zone[@resolver]`.
- **Vulnerability checks**:
  - Active probes: Heartbleed, OpenSSL CCS injection, ROBOT, TLS version
    intolerance and GREASE intolerance. `--safe` skips the intrusive ones.
  - Derived from the scan: DROWN, POODLE, BEAST, CRIME, BREACH, FREAK,
    Logjam, Sweet32, RC4, LUCKY13, Raccoon, insecure renegotiation and
    downgrade protection.
  - Ticketbleed is listed as "not tested".
- **Client handshake simulations** for 12 browsers, runtimes and legacy
  clients.
- **HTTP security headers** on HTTPS ports: HSTS, compression (BREACH),
  HPKP.
- **SSL Labs-style grading**: grade caps with reasons, T (untrusted) and M
  (name mismatch) grades with the "if trusted" grade, and A+ requiring PQ
  key exchange plus HSTS ≥ 180 days.
- **Certificate expiry as a separate check** with configurable soft and
  hard limits (`--expiry-warn`, `--expiry-crit`; also in the GUI), plus
  per-service days left.
- **Wildcard certificates** are now a low finding, or medium when malformed
  or overly broad.
- **Certificate cache with change detection**:
  - Reports whether each certificate is new, unchanged, renewed or changed,
    with a field-level diff and history.
  - Exclusion patterns, drop, clear and list commands (`--cache*` flags);
    a Cache tab in the GUI; `/api/cache` endpoints.
- **`mx:domain` targets**: the domain's MX hosts over STARTTLS, plus
  MTA-STS and TLS-RPT policy checks.
- **More ports and STARTTLS dialects**:
  - `-p tls` covers about 45 named TLS/STARTTLS/SSH ports, and `-p common`
    is broader.
  - New dialects: NNTP, ManageSieve, RDP, MySQL, XMPP server-to-server.
- **Counters** in every report: services per TLS version, newest version
  per service, grades, PQ key exchange, vulnerable and expiring services.
  Each host header shows its newest TLS version.
- **Sorting**: `--sort`/`--desc` on the CLI; click-to-sort columns in every
  GUI and HTML-report table.
- **Parallelism and web port**: `-t/--threads` (and the GUI's "Parallel
  scans" field) for parallel workers; `--port`/`--web-port` for the GUI.
- **Post-quantum advice** following the CIRG statement of 30 Nov 2026:
  prefer the highest ML-KEM/ML-DSA level and hybrids.
- `docs/REFERENCES.md`.
- GitHub Actions CI: gofmt, vet, race-enabled tests, cross-builds,
  govulncheck.

## 0.1.0
- Initial release: TLS/SSH scanning, cipher and group enumeration incl.
  ML-KEM hybrids, certificate and key file analysis, reports, web GUI.
