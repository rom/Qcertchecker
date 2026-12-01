# References

The standards, research and tools that qcertchecker's checks, ratings and
recommendations are based on. Each entry notes what it is used for. Tool
documentation (SSL Labs, ssl.org, CheckTLS) shaped *which* checks exist and
how they are presented. Normative behaviour comes from the RFCs and NIST
documents.

## Comparable tools (inspiration, not normative)

| Tool | What it offers | What qcertchecker took from it |
|---|---|---|
| [Qualys SSL Labs — SSL Server Test](https://www.ssllabs.com/ssltest/) | Deep analysis of a public HTTPS server: protocols, cipher suites, handshake simulation, protocol details and vulnerabilities, HSTS. | Client handshake simulations; the vulnerability table; HSTS as an A+ condition; T and M grades. |
| [SSL Labs — SSL Server Rating Guide](https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide) (version 2009r, 16 May 2025; the guide notes it is not fully up to date) | Category weights, zero-score certificate issues, grade caps (F/C/B/A-), T (untrusted) and M (name mismatch) grades, A+ requirements. | Grade caps in `internal/scanner/grading.go` (simplified): F for SSLv2, insecure renegotiation, Heartbleed / CCS injection / ROBOT, export suites, RC4-only, DH < 1024 bits; C for SSLv3/POODLE, no TLS 1.2, compression, RC4 or 64-bit ciphers with TLS ≥ 1.1; B for TLS 1.0/1.1, no forward secrecy, no AEAD, DH < 2048 bits, incomplete chain; A- for no TLS 1.3 or missing/short HSTS; A+ needs HSTS ≥ 180 days (here also PQ key exchange). |
| [ssl.org SSL Checker](https://www.ssl.org/) | Public-host checker: certificate details, expiry, TLS protocols, ciphers, vulnerabilities (BEAST, POODLE, Heartbeat, Ticketbleed, ROBOT…), server headers incl. HSTS. | Confirms the baseline check set; days-to-expiry; server headers. |
| [CheckTLS](https://www.checktls.com/) and its [Receiver Test](https://www.checktls.com/testreceiver.html) (commercial) | E-mail TLS: per-MX connect → EHLO → STARTTLS → TLS → certificate (hostname, chain, not self-signed); optional MTA-STS, DANE, DNSSEC, revocation; a TLS-version based "Confidence Factor". | `mx:domain` targets: MX lookup, STARTTLS on port 25 with full TLS/certificate analysis, MTA-STS and TLS-RPT checks. DANE is not implemented (needs DNSSEC-validated TLSA lookups). |
| [testssl.sh](https://testssl.sh/), [SSLyze](https://github.com/nabla-c0d3/sslyze), [ssh-audit](https://github.com/jtesta/ssh-audit) | Open-source TLS and SSH scanners. | General approach: raw ClientHellos to enumerate suites, safe Heartbleed/CCS detection, SSH algorithm ratings. |

## Post-quantum cryptography

- **Cryptography Incident Review Group (CIRG), "Initial Assessment of Anthropic's Findings on Lattice Cryptography"**, statement 1, 30 November 2026 — <https://cirg.org/statements/1/>.
  - Finding: a quantum, quasi-polynomial-time algorithm for some module-lattice problems (some Ring-/Module-LWE versions).
  - Against ML-KEM and ML-DSA it needs "vastly more computation than the best previously known attacks", which the statement calls "galactic". No classical improvement and no improvement on unstructured lattices.
  - Recommendations:
    - continue the PQ transition;
    - "choose the highest security level each application can support";
    - "hybrids that combine schemes based on different mathematical foundations";
    - crypto-agility.
  - **How qcertchecker uses it:**
    - an info finding when a service offers ML-KEM-768 hybrids but no ML-KEM-1024 hybrid;
    - a low finding for pure ML-KEM without a classical hybrid;
    - info findings recommending ML-DSA-87 / SLH-DSA / composite signatures for lower-level lattice certificates;
    - for SSH, a note when `mlkem1024nistp384-sha384` is missing.
  - The quantum verdicts are unchanged: ML-KEM / ML-DSA still count as post-quantum.
- **anthropics/formal-math — `lattices/`** — <https://github.com/anthropics/formal-math/tree/main/lattices>. The research papers and Lean 4 formalisation behind the CIRG statement. Its README states the results are asymptotic and "not practical for the parameter sets of ML-KEM and ML-DSA". This is background only; it does not drive any check.
- **FIPS 203** (ML-KEM), **FIPS 204** (ML-DSA), **FIPS 205** (SLH-DSA), NIST, August 2024: algorithm names, security categories and OIDs (`2.16.840.1.101.3.4.3.17–31`, `…4.4.1–3`).
- **IANA TLS Supported Groups registry** — <https://www.iana.org/assignments/tls-parameters/>: code points for X25519MLKEM768 (4588), SecP256r1MLKEM768 (4587), SecP384r1MLKEM1024 (4589), MLKEM512/768/1024 (512–514) and the obsolete Kyber drafts. The registry lists the hybrids as RFC 10024 and pure ML-KEM as draft-ietf-tls-mlkem. All of qcertchecker's cipher-suite, group and signature-scheme tables are generated from these registries.
- **draft-ietf-lamps-pq-composite-sigs**: composite ML-DSA OIDs (`1.3.6.1.5.5.7.6.37–54`). The names may change while the draft is in progress.
- **ITU-T X.509 (10/2019) §9.8**: alternative public key / signature extensions (`2.5.29.72–74`), recognised as "catalyst" hybrid certificates.
- **draft-ietf-sshm-mlkem-hybrid-kex** (`mlkem768x25519-sha256`) and **draft-josefsson-ntruprime-ssh** (`sntrup761x25519-sha512`): post-quantum SSH key exchange.
- **NIST IR 8547** (draft), *Transition to Post-Quantum Cryptography Standards*: deprecation of quantum-vulnerable algorithms (112-bit security deprecated after 2030, disallowed after 2035).
- **NIST SP 800-57 Part 1 Rev. 5**: security strengths of RSA, ECC and DH key sizes (`rsaSecurity`, group bit strengths).

## TLS protocol

- RFC 8446 (TLS 1.3), RFC 5246 (TLS 1.2), RFC 4346 / 2246 (TLS 1.1 / 1.0), RFC 6101 (SSLv3).
- RFC 6176 (prohibiting SSLv2), RFC 7568 (deprecating SSLv3), RFC 8996 (deprecating TLS 1.0 and 1.1).
- RFC 7465 (prohibiting RC4), RFC 7919 (FFDHE groups), RFC 8422 (ECC cipher suites).
- RFC 5746 (secure renegotiation), RFC 7507 (TLS_FALLBACK_SCSV), RFC 7627 (extended master secret).
- RFC 6520 (heartbeat), RFC 7301 (ALPN), RFC 6066 (SNI, status_request), RFC 7685 (padding).
- RFC 8701 (GREASE): used for the GREASE-intolerance probe.

## Vulnerabilities checked

| Check | Reference |
|---|---|
| Heartbleed | CVE-2014-0160; RFC 6520 §4 (a well-behaved server silently discards malformed heartbeats) |
| OpenSSL CCS injection | CVE-2014-0224 |
| ROBOT | CVE-2017-13099 and related; Böck, Somorovsky, Young, "Return Of Bleichenbacher's Oracle Threat", USENIX Security 2018 |
| DROWN | CVE-2016-0800; Aviram et al., USENIX Security 2016 |
| POODLE (SSLv3) | CVE-2014-3566 |
| BEAST | CVE-2011-3389 |
| CRIME / BREACH | CVE-2012-4929 / CVE-2013-3587 |
| FREAK / Logjam | CVE-2015-0204 / CVE-2015-4000; Adrian et al., "Imperfect Forward Secrecy", CCS 2015 |
| Sweet32 | CVE-2016-2183; Bhargavan & Leurent, CCS 2016 |
| RC4 biases | CVE-2013-2566, CVE-2015-2808 |
| LUCKY13 | CVE-2013-0169 |
| Raccoon | CVE-2020-1968 |
| Insecure renegotiation | CVE-2009-3555 |
| Ticketbleed (reported "not tested") | CVE-2016-9244 |
| Terrapin (SSH) | CVE-2023-48795; Bäumer, Brinkmann, Schwenk, USENIX Security 2024 |
| regreSSHion (SSH version hint) | CVE-2024-6387 |

## Certificates and PKI

- RFC 5280 (X.509 profile), RFC 6125 / RFC 9525 (service identity / hostname matching).
- CA/Browser Forum Baseline Requirements: 398-day maximum validity, shrinking to 47 days by 2029 under ballot SC-081; serial-number entropy; serverAuth EKU.
- RFC 6960 (OCSP), RFC 7633 (TLS Feature / OCSP Must-Staple), RFC 6962 / RFC 9162 (Certificate Transparency).
- RFC 6797 (HTTP Strict Transport Security; the 180-day threshold follows SSL Labs).
- RFC 7468 (PEM), RFC 2315 / RFC 5652 (PKCS#7 / CMS), RFC 7292 (PKCS#12), RFC 5208 / 5958 (PKCS#8).
- CVE-2020-0601 (explicit-parameter EC certificates).

## E-mail transport security

- RFC 8461 (MTA-STS): policy TXT record, HTTPS policy fetch, `mx` pattern matching.
- RFC 8460 (SMTP TLS reporting).
- RFC 7672 / RFC 6698 (DANE for SMTP / TLSA): not checked.
- RFC 3207 (SMTP STARTTLS), RFC 2595 (IMAP/POP3), RFC 4217 (FTP), RFC 4642 (NNTP), RFC 5804 (ManageSieve), RFC 6120 (XMPP), RFC 4513 (LDAP), [MS-RDPBCGR] (RDP security negotiation), MySQL and PostgreSQL protocol documentation.

## RDP

- [MS-RDPBCGR] Remote Desktop Protocol: Basic Connectivity and Graphics
  Remoting, §2.2.1.1–2.2.1.2: negotiation request and response, protocol
  flags, failure codes.
- CVE-2019-0708 (BlueKeep). CVE-2005-1794 (standard RDP security
  man-in-the-middle).

## IKE / IPsec

- RFC 7296 (IKEv2), RFC 2409 (IKEv1), RFC 9395 (deprecation of IKEv1 and
  obsolete algorithms).
- RFC 8247 (algorithm implementation requirements for IKEv2).
- RFC 3948 (UDP encapsulation, NAT-T), RFC 7383 (fragmentation),
  RFC 9242 (IKE_INTERMEDIATE), RFC 9370 (multiple key exchanges).
- draft-ietf-ipsecme-ikev2-mlkem (ML-KEM in IKEv2; transform IDs 35–37).
- IANA "Internet Key Exchange Version 2 (IKEv2) Parameters" registry
  (transform IDs).
- ike-scan / psk-crack (NTA Monitor): IKEv1 aggressive-mode PSK cracking.

## DNS and DNSSEC

- RFC 1035, RFC 6891 (EDNS0), RFC 7766 (DNS over TCP).
- RFC 4033–4035 (DNSSEC), RFC 4034 Appendix B (key tag), RFC 5155 (NSEC3).
- RFC 8624 (algorithm implementation requirements and usage guidance).
- RFC 9276 (NSEC3 parameter guidance: zero iterations, empty salt).
- RFC 2182 (secondary servers).
- RFC 5358 (preventing open-resolver amplification).
- dnssec-failed.org (Comcast): a deliberately broken zone used to test
  resolver validation.

## SMB

- [MS-SMB2] Server Message Block Protocol Versions 2 and 3: NEGOTIATE, negotiate contexts, SESSION_SETUP.
- [MS-NLMP] NT LAN Manager Authentication Protocol: CHALLENGE_MESSAGE, AV pairs, VERSION.
- [MS-SPNG] SPNEGO extensions; RFC 4178 (SPNEGO).
- CVE-2017-0144 (EternalBlue, SMBv1). Microsoft: "SMBv1 is not installed by default" (2017). Signing is required by default in Windows 11 24H2 / Server 2025.

## Kerberos

- RFC 4120 (Kerberos V5): AS-REQ, KRB-ERROR, PA-ETYPE-INFO2.
- RFC 3961/3962 (encryption types, AES), RFC 4757 (RC4-HMAC), RFC 8009 (AES-SHA2), RFC 6803 (Camellia).
- RFC 6649 (deprecating DES), RFC 8429 (deprecating 3DES and RC4).
- AS-REP roasting and Kerberoasting: the published attack techniques (e.g. Impacket GetNPUsers / GetUserSPNs).

## SNMP

- RFC 3411 (SNMP architecture; SnmpEngineID format), RFC 3412 (message processing), RFC 3414 (USM; §4 discovery), RFC 3416 (protocol operations).
- RFC 3826 (AES for USM), RFC 7860 (HMAC-SHA-2 for USM); RFC 1157 (SNMPv1), RFC 1901 (SNMPv2c community-based).
- IANA Private Enterprise Numbers (engine ID vendor field).

## OpenVPN

- OpenVPN wire protocol (`ssl_pkt.h`, `reliable.c` in the OpenVPN source; "OpenVPN protocol" draft documentation): opcodes, session IDs, packet IDs and ACKs.
- OpenVPN reference manual: `--tls-auth`, `--tls-crypt`, `--tls-crypt-v2`, `--data-ciphers` (BF-CBC removed from the defaults in OpenVPN 2.5).

## WireGuard

- J. A. Donenfeld, "WireGuard: Next Generation Kernel Network Tunnel" (NDSS 2017), §5.4 (handshake messages, MAC1/MAC2, cookies).
- The Noise Protocol Framework (IKpsk2 pattern); RFC 7748 (X25519); RFC 7693 (BLAKE2s); RFC 2104 (HMAC); RFC 8439 (ChaCha20-Poly1305); TAI64N timestamps.
- Rosenpass: post-quantum key exchange that feeds WireGuard's preshared key.

## QUIC

- RFC 9000 (QUIC transport: packets, frames, transport parameters, version negotiation, Retry, anti-amplification), RFC 9001 (QUIC-TLS: initial secrets, packet and header protection; Appendix A test vectors), RFC 9002 (loss detection and PTO).
- RFC 9369 (QUIC v2), RFC 8999 (version-independent properties), RFC 9114 (HTTP/3, ALPN h3), RFC 9250 (DNS over QUIC, ALPN doq).
- Go `crypto/tls` QUICConn API (TLS 1.3 for QUIC).

## NTS

- RFC 8915 (Network Time Security for NTP): NTS-KE records, ALPN `ntske/1`, TLS 1.3 requirement, cookies, AEAD negotiation.
- RFC 5297 (AES-SIV), RFC 8452 (AES-GCM-SIV); IANA "AEAD Algorithms" and "NTS Key Establishment Record Types" registries.

## IPMI

- Intelligent Platform Management Interface Specification v2.0 rev. 1.1: §13 (RMCP, RMCP+ and RAKP), §22.13 (Get Channel Authentication Capabilities).
- CVE-2013-4786 (IPMI 2.0 RAKP password-hash disclosure), CVE-2013-4782 (cipher suite 0 authentication bypass), and Dan Farmer's "IPMI: Freight Train to Hell" (2013) and US-CERT TA13-207A (risks of BMCs on untrusted networks).
- nmap `ipmi-version` script (the same unauthenticated discovery request).

## VNC

- RFC 6143 (The Remote Framebuffer Protocol): version handshake, security types, VNC Authentication.
- VeNCrypt (as implemented by TigerVNC, libvncserver and QEMU): version 0.2 and subtypes 256–264.
- IANA "RFB Security Types" registry; nmap `vnc-info`.

## LDAP

- RFC 4511 (LDAP protocol), RFC 4512 §5.1 (root DSE), RFC 4513 (authentication methods, anonymous and unauthenticated binds, StartTLS), RFC 4422 (SASL), RFC 6331 (DIGEST-MD5 to historic), RFC 3494 (LDAPv2 to historic).
- Microsoft ADV190023 (LDAP channel binding and signing), "Domain controller: LDAP server signing requirements", and the [MS-ADTS] root DSE attributes (domainFunctionality, forestFunctionality, supportedCapabilities).

## SQL Server

- [MS-TDS] Tabular Data Stream Protocol: §2.2.6.5 PRELOGIN (VERSION, ENCRYPTION), §3.2.5.2 (TLS handshake carried in PRELOGIN packets), TDS 8.0 (TLS-first, ALPN `tds/8.0`).
- Microsoft: "Configure SQL Server Database Engine for encrypting connections", "TDS 8.0 and strict encryption" (SQL Server 2022), and the SQL Server lifecycle dates.

## RadSec

- RFC 6614 (TLS Encryption for RADIUS: mutual authentication, port 2083), RFC 7360 (RADIUS over DTLS), RFC 9765 (RADIUS/1.1 via ALPN, removing MD5).
- RFC 9765 and the IETF RADEXT drafts on deprecating insecure transports (BlastRADIUS, CVE-2024-3596, showed the MD5 Response Authenticator weakness).

## MongoDB

- MongoDB Wire Protocol (OP_MSG, legacy OP_QUERY/OP_REPLY), the `hello`/`isMaster` handshake (maxWireVersion per release), BSON specification (bsonspec.org).
- MongoDB Security Checklist: enable access control, `net.tls.mode: requireTLS`, X.509 client authentication; MongoDB support policy (6.0 EOL July 2025, 7.0 EOL August 2026).

## Redis / Valkey

- RESP protocol specification; Redis Security (protected mode, `requirepass`, ACLs since 6.0) and TLS (`tls-port`, `tls-auth-clients`, `port 0`).
- Valkey documentation (fork of Redis 7.2.4, `valkey_version` in INFO).

## CAA and DANE

- RFC 8659 (DNS Certification Authority Authorization, CAA), RFC 8657 (CAA `accounturi` and `validationmethods`), CA/Browser Forum Baseline Requirements §3.2.2.8 (CAA checking), the CCADB list of CAA identifiers.
- RFC 6698 (DANE TLSA), RFC 7671 (DANE operational guidance), RFC 7672 (SMTP security via opportunistic DANE TLS), RFC 7218 (TLSA acronyms: PKIX-TA, PKIX-EE, DANE-TA, DANE-EE).

## Revocation and Certificate Transparency

- RFC 6960 (OCSP), RFC 5019 (lightweight OCSP profile), RFC 7633 (TLS Feature / OCSP Must-Staple), RFC 5280 §5 (CRLs).
- CA/Browser Forum Baseline Requirements §4.9 (revocation, OCSP freshness, CRL requirements), and the 2023 ballot SC063 making OCSP optional (Let's Encrypt ended OCSP in 2025).
- RFC 6962 (Certificate Transparency), the Chrome CT Policy and Apple's Certificate Transparency policy (SCT counts by certificate lifetime), and crt.sh (Sectigo's CT search).

## Certificate chains

- RFC 5280 §4.2.1.9 (basicConstraints, pathLen), §4.2.1.3 (keyUsage), §4.2.2.1 (AIA caIssuers), §6 (path validation).
- RFC 8446 §4.4.2: the server's certificate_list must contain the chain (the root may be omitted).
- CA/Browser Forum Baseline Requirements (intermediate profiles and EKU).
- Distrust announcements: Mozilla and Google on WoSign/StartCom (2016–2017), Camerfirma (2021), TrustCor (2022), Entrust (2024), Chunghwa Telecom and NetLock (2025).

## SSH

- RFC 4251–4253 (SSH architecture, transport), RFC 8308 (extension negotiation), RFC 8332 (rsa-sha2), RFC 8709 (Ed25519/Ed448), RFC 9142 (key-exchange method recommendations), OpenSSH `PROTOCOL.certkeys` (certificate format) and `PROTOCOL` (strict KEX).
