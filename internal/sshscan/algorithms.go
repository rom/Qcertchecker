package sshscan

import (
	"strings"

	"github.com/rom/qcertchecker/internal/model"
)

type rating struct {
	strength string
	quantum  model.Quantum
	note     string
}

const (
	strong     = "strong"
	acceptable = "acceptable"
	weak       = "weak"
	insecure   = "insecure"
	unknown    = "unknown"
)

var (
	qv = model.QuantumVulnerable
	qh = model.QuantumHybrid
	qs = model.QuantumSafe
)

var kexRatings = map[string]rating{
	"mlkem768x25519-sha256":                  {strong, qh, "ML-KEM-768 + X25519 hybrid (post-quantum)"},
	"mlkem768nistp256-sha256":                {strong, qh, "ML-KEM-768 + P-256 hybrid (post-quantum)"},
	"mlkem1024nistp384-sha384":               {strong, qh, "ML-KEM-1024 + P-384 hybrid (post-quantum)"},
	"sntrup761x25519-sha512":                 {strong, qh, "Streamlined NTRU Prime + X25519 hybrid (post-quantum)"},
	"sntrup761x25519-sha512@openssh.com":     {strong, qh, "Streamlined NTRU Prime + X25519 hybrid (post-quantum)"},
	"sntrup4591761x25519-sha512@tinyssh.org": {weak, qh, "withdrawn NTRU Prime parameter set"},
	"curve25519-sha256":                      {strong, qv, ""},
	"curve25519-sha256@libssh.org":           {strong, qv, ""},
	"curve448-sha512":                        {strong, qv, ""},
	"ecdh-sha2-nistp256":                     {acceptable, qv, "NIST P-256"},
	"ecdh-sha2-nistp384":                     {acceptable, qv, "NIST P-384"},
	"ecdh-sha2-nistp521":                     {acceptable, qv, "NIST P-521"},
	"diffie-hellman-group14-sha256":          {acceptable, qv, "2048-bit MODP"},
	"diffie-hellman-group15-sha512":          {strong, qv, "3072-bit MODP"},
	"diffie-hellman-group16-sha512":          {strong, qv, "4096-bit MODP"},
	"diffie-hellman-group17-sha512":          {strong, qv, "6144-bit MODP"},
	"diffie-hellman-group18-sha512":          {strong, qv, "8192-bit MODP"},
	"diffie-hellman-group-exchange-sha256":   {acceptable, qv, "server-chosen group size"},
	"diffie-hellman-group14-sha1":            {weak, qv, "SHA-1 exchange hash"},
	"diffie-hellman-group-exchange-sha1":     {weak, qv, "SHA-1 exchange hash"},
	"diffie-hellman-group1-sha1":             {insecure, qv, "1024-bit MODP with SHA-1 (Logjam)"},
	"ecmqv-sha2":                             {weak, qv, "patent-encumbered, rarely implemented"},
	"rsa1024-sha1":                           {insecure, qv, "RSA 1024 key exchange"},
	"rsa2048-sha256":                         {acceptable, qv, ""},
	"kexguess2@matt.ucc.asn.au":              {acceptable, model.QuantumNA, "Dropbear pseudo-algorithm"},
	"ext-info-s":                             {acceptable, model.QuantumNA, "pseudo-algorithm: server supports extension negotiation (RFC 8308)"},
	"ext-info-c":                             {acceptable, model.QuantumNA, "pseudo-algorithm"},
	"kex-strict-s-v00@openssh.com":           {strong, model.QuantumNA, "pseudo-algorithm: strict KEX (Terrapin countermeasure)"},
	"kex-strict-s":                           {strong, model.QuantumNA, "pseudo-algorithm: strict KEX (Terrapin countermeasure)"},
}

var hostKeyRatings = map[string]rating{
	"ssh-ed25519":                        {strong, qv, ""},
	"ssh-ed448":                          {strong, qv, ""},
	"sk-ssh-ed25519@openssh.com":         {strong, qv, "FIDO security key"},
	"rsa-sha2-512":                       {acceptable, qv, "RSA with SHA-512"},
	"rsa-sha2-256":                       {acceptable, qv, "RSA with SHA-256"},
	"ecdsa-sha2-nistp256":                {acceptable, qv, "NIST P-256"},
	"ecdsa-sha2-nistp384":                {acceptable, qv, "NIST P-384"},
	"ecdsa-sha2-nistp521":                {acceptable, qv, "NIST P-521"},
	"sk-ecdsa-sha2-nistp256@openssh.com": {acceptable, qv, "FIDO security key"},
	"ssh-rsa":                            {weak, qv, "RSA with SHA-1 signatures (disabled by default since OpenSSH 8.8)"},
	"ssh-dss":                            {insecure, qv, "DSA 1024-bit (removed from OpenSSH 9.8+)"},
	"x509v3-ssh-rsa":                     {weak, qv, "X.509 RSA with SHA-1"},
	"x509v3-sign-rsa":                    {weak, qv, "X.509 RSA with SHA-1"},
	"x509v3-ssh-dss":                     {insecure, qv, "X.509 DSA"},
	"x509v3-rsa2048-sha256":              {acceptable, qv, "X.509 RSA"},
	"x509v3-ecdsa-sha2-nistp256":         {acceptable, qv, "X.509 ECDSA"},
	"x509v3-ecdsa-sha2-nistp384":         {acceptable, qv, "X.509 ECDSA"},
	"x509v3-ecdsa-sha2-nistp521":         {acceptable, qv, "X.509 ECDSA"},
}

var cipherRatings = map[string]rating{
	"chacha20-poly1305@openssh.com": {strong, "", "AEAD (affected by Terrapin unless strict KEX)"},
	"aes256-gcm@openssh.com":        {strong, "", "AEAD"},
	"aes128-gcm@openssh.com":        {strong, "", "AEAD"},
	"aes256-gcm":                    {strong, "", "AEAD"},
	"aes128-gcm":                    {strong, "", "AEAD"},
	"aes256-ctr":                    {strong, "", ""},
	"aes192-ctr":                    {strong, "", ""},
	"aes128-ctr":                    {strong, "", ""},
	"aes256-cbc":                    {weak, "", "CBC mode (plaintext-recovery attacks, Terrapin with EtM)"},
	"aes192-cbc":                    {weak, "", "CBC mode"},
	"aes128-cbc":                    {weak, "", "CBC mode"},
	"rijndael-cbc@lysator.liu.se":   {weak, "", "CBC mode"},
	"3des-cbc":                      {insecure, "", "64-bit block (Sweet32), CBC"},
	"3des-ctr":                      {weak, "", "64-bit block"},
	"blowfish-cbc":                  {insecure, "", "64-bit block, CBC"},
	"blowfish-ctr":                  {weak, "", "64-bit block"},
	"cast128-cbc":                   {insecure, "", "64-bit block, CBC"},
	"idea-cbc":                      {insecure, "", "64-bit block, CBC"},
	"twofish-cbc":                   {weak, "", "CBC mode"},
	"twofish256-cbc":                {weak, "", "CBC mode"},
	"twofish128-ctr":                {acceptable, "", ""},
	"twofish256-ctr":                {acceptable, "", ""},
	"serpent256-ctr":                {acceptable, "", ""},
	"camellia256-ctr":               {acceptable, "", ""},
	"arcfour":                       {insecure, "", "RC4"},
	"arcfour128":                    {insecure, "", "RC4"},
	"arcfour256":                    {insecure, "", "RC4"},
	"des-cbc":                       {insecure, "", "single DES"},
	"none":                          {insecure, "", "no encryption"},
}

var macRatings = map[string]rating{
	"hmac-sha2-512-etm@openssh.com":  {strong, "", "encrypt-then-MAC (affected by Terrapin with CBC unless strict KEX)"},
	"hmac-sha2-256-etm@openssh.com":  {strong, "", "encrypt-then-MAC (affected by Terrapin with CBC unless strict KEX)"},
	"umac-128-etm@openssh.com":       {strong, "", "encrypt-then-MAC"},
	"hmac-sha2-512":                  {acceptable, "", "encrypt-and-MAC"},
	"hmac-sha2-256":                  {acceptable, "", "encrypt-and-MAC"},
	"umac-128@openssh.com":           {acceptable, "", "encrypt-and-MAC"},
	"hmac-sha1-etm@openssh.com":      {weak, "", "SHA-1"},
	"hmac-sha1":                      {weak, "", "SHA-1, encrypt-and-MAC"},
	"umac-64-etm@openssh.com":        {weak, "", "64-bit tag"},
	"umac-64@openssh.com":            {weak, "", "64-bit tag, encrypt-and-MAC"},
	"hmac-sha1-96":                   {weak, "", "truncated SHA-1"},
	"hmac-sha1-96-etm@openssh.com":   {weak, "", "truncated SHA-1"},
	"hmac-md5":                       {insecure, "", "MD5"},
	"hmac-md5-96":                    {insecure, "", "truncated MD5"},
	"hmac-md5-etm@openssh.com":       {insecure, "", "MD5"},
	"hmac-md5-96-etm@openssh.com":    {insecure, "", "MD5"},
	"hmac-ripemd160":                 {weak, "", ""},
	"hmac-ripemd160@openssh.com":     {weak, "", ""},
	"hmac-ripemd160-etm@openssh.com": {weak, "", ""},
	"none":                           {insecure, "", "no integrity protection"},
}

func rate(table map[string]rating, name string, kind string) model.SSHAlgorithm {
	if r, ok := table[name]; ok {
		return model.SSHAlgorithm{Name: name, Strength: r.strength, Quantum: r.quantum, Note: r.note}
	}
	a := model.SSHAlgorithm{Name: name, Strength: unknown}
	ln := strings.ToLower(name)
	switch kind {
	case "hostkey":
		if strings.HasSuffix(ln, "-cert-v01@openssh.com") {
			base := strings.TrimSuffix(name, "-cert-v01@openssh.com")
			a = rate(table, base, kind)
			a.Name = name
			a.Note = strings.TrimPrefix(a.Note+"; OpenSSH certificate", "; ")
			return a
		}
		a.Quantum = qv
		if strings.Contains(ln, "mldsa") || strings.Contains(ln, "slhdsa") || strings.Contains(ln, "falcon") || strings.Contains(ln, "sphincs") {
			a.Strength, a.Quantum, a.Note = strong, qs, "post-quantum signature"
			if strings.Contains(ln, "ed25519") || strings.Contains(ln, "p256") || strings.Contains(ln, "rsa") {
				a.Quantum = qh
			}
		}
	case "kex":
		a.Quantum = qv
		if strings.Contains(ln, "mlkem") || strings.Contains(ln, "kyber") || strings.Contains(ln, "sntrup") ||
			strings.Contains(ln, "frodo") || strings.Contains(ln, "ntru") {
			a.Strength, a.Quantum, a.Note = strong, qh, "post-quantum hybrid key exchange"
		}
	}
	return a
}
