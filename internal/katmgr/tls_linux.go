//go:build linux

package katmgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"strings"
	"time"
)

func randomInt(n int) int {
	i, e := rand.Int(rand.Reader, big.NewInt(int64(n)))
	must(e)
	return int(i.Int64())
}
func randomChars(chars string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[randomInt(len(chars))]
	}
	return string(b)
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func randomCredential(k, method string) string {
	if k == "anytls" {
		b := []byte(randomChars(alnum, 14) + randomChars("-/@", 2))
		for i := len(b) - 1; i > 0; i-- {
			j := randomInt(i + 1)
			b[i], b[j] = b[j], b[i]
		}
		return string(b)
	}
	if k != "ss" {
		return randomChars(alnum, 20)
	}
	n, ok := methodBytes[method]
	require(ok)
	if n != 0 {
		b := make([]byte, n)
		_, e := rand.Read(b)
		must(e)
		return base64.StdEncoding.EncodeToString(b)
	}
	b := make([]byte, 18)
	_, e := rand.Read(b)
	must(e)
	s := base64.StdEncoding.EncodeToString(b)
	s = strings.NewReplacer("=", "", "+", "", "/", "").Replace(s)
	return s[:min(20, len(s))]
}
func readCertificate(p string) []byte {
	parents(p, true)
	trustedDir(filepath.Dir(p), false)
	resolved, e := filepath.EvalSymlinks(p)
	must(e)
	parents(resolved, true)
	trustedDir(filepath.Dir(resolved), false)
	return regular(resolved)
}
func leaf(b []byte) *x509.Certificate {
	p, _ := pem.Decode(b)
	require(p != nil && p.Type == "CERTIFICATE")
	c, e := x509.ParseCertificate(p.Bytes)
	must(e)
	return c
}
func certificate(cert, key []byte) {
	pair, e := tls.X509KeyPair(cert, key)
	must(e)
	require(len(pair.Certificate) > 0)
	c, e := x509.ParseCertificate(pair.Certificate[0])
	must(e)
	require(time.Now().Before(c.NotAfter))
	// Preserve the reference SSLContext's 112-bit security floor for supplied
	// material, rather than silently accepting weak keys that X509KeyPair parses.
	for _, der := range pair.Certificate {
		cert, e := x509.ParseCertificate(der)
		must(e)
		switch pub := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			require(pub.N.BitLen() >= 2048)
		case *ecdsa.PublicKey:
			require(pub.Curve.Params().BitSize >= 224)
		}
		if cert.Subject.String() != cert.Issuer.String() {
			require(cert.SignatureAlgorithm != x509.MD2WithRSA && cert.SignatureAlgorithm != x509.MD5WithRSA && cert.SignatureAlgorithm != x509.SHA1WithRSA && cert.SignatureAlgorithm != x509.DSAWithSHA1 && cert.SignatureAlgorithm != x509.ECDSAWithSHA1)
		}
	}
}
func certificateMode(cert []byte) string {
	c := leaf(cert)
	if c.Subject.String() == c.Issuer.String() {
		return "self-signed"
	}
	return "supplied"
}
func covers(b []byte, n string) bool {
	c := leaf(b) // Match OpenSSL's SAN-first/CN fallback, including older supplied certs.
	if len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 {
		c.DNSNames = []string{c.Subject.CommonName}
	}
	return c.VerifyHostname(n) == nil
}
func certSNI(b []byte) string {
	c := leaf(b)
	names := c.DNSNames
	if len(names) == 0 {
		names = []string{c.Subject.CommonName}
	}
	for _, n := range names {
		if attempt(func() { domain(n); require(!strings.HasPrefix(n, "*") && !strings.HasSuffix(n, ".")) }) == nil && covers(b, n) {
			return n
		}
	}
	return ""
}
func validSNI(cert []byte, sni string) {
	e := attempt(func() { domain(sni); require(!strings.HasSuffix(sni, ".") && !strings.HasPrefix(sni, "*")) })
	if e != nil {
		fail("--sni 必须是域名；未做任何改动")
	}
	if !covers(cert, sni) {
		fail("证书不包含指定 SNI；未做任何改动")
	}
}
func selfSigned() ([]byte, []byte) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(e)
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	must(e)
	now := time.Now()
	c := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "kat-manager"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(0, 0, 3650), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	must(e)
	k, e := x509.MarshalPKCS8PrivateKey(key)
	must(e)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})
}

// Keep the v0.2.0 default paths for kind-named nodes. Additional nodes use a
// collision-free hash below the same protocol directory; names may contain '/' .
func certFolder(k, n string) string {
	p := "/etc/kat/" + k
	if k != n {
		p += "/" + hash([]byte(n))
	}
	return p
}

type tlsChange struct {
	Policy, SNI string
	Materials   []material
	Check       obj
	External    map[string]bool
	Sums        string
}

func (m *manager) prepareTLS(k, n string, in obj, install bool, item *installation) tlsChange {
	a := m.a
	r := tlsChange{Check: object(clone(in)), External: map[string]bool{}}
	if k != "anytls" && k != "trojan" {
		fail("该协议不使用证书")
	}
	var cert, key []byte
	if a.Cert != "" || a.Key != "" {
		if a.Cert == "" || a.Key == "" {
			fail("自备证书需要同时给出 --cert 和 --key")
		}
		cert = regular(a.Cert)
		key = secret(a.Key)
		certificate(cert, key)
		if k == "anytls" {
			if a.TLSPolicy != "legacy-insecure" || !a.Ack {
				fail("AnyTLS 自备证书需要 --tls-policy legacy-insecure --ack-certificate-change")
			}
			r.Policy = "legacy-insecure"
		} else {
			r.Policy = certificateMode(cert)
			if r.Policy == "supplied" {
				r.SNI = a.SNI
				if r.SNI == "" {
					r.SNI = certSNI(cert)
				}
				if r.SNI == "" {
					fail("无法从证书中取得域名；请用 --sni 指定")
				}
				validSNI(cert, r.SNI)
			} else if a.SNI != "" {
				fail("自签证书不使用 --sni")
			}
		}
	} else if k == "anytls" {
		if install {
			if a.Ack || (a.TLSPolicy != "" && a.TLSPolicy != "random-insecure") {
				fail("--tls-policy/--ack-certificate-change 需要与 --cert/--key 一起使用")
			}
		} else if a.TLSPolicy != "random-insecure" || !a.Ack {
			fail("切回随机证书需要 --tls-policy random-insecure --ack-certificate-change")
		}
		r.Policy = "random-insecure"
		delete(in, "tls")
		r.Check = object(clone(in))
		return r
	} else if install {
		if a.SNI != "" {
			fail("--sni 只用于 --cert/--key 自备证书")
		}
		cert, key = selfSigned()
		r.Policy = "self-signed"
	} else if a.SNI != "" {
		tls := shape(in["tls"], []string{"cert", "key"}, nil)
		cert := readCertificate(m.t(str(tls["cert"])))
		require(certificateMode(cert) == "supplied")
		validSNI(cert, a.SNI)
		r.Policy = "supplied"
		r.SNI = a.SNI
		r.Sums = certSums(item.Raw, n, false)
		return r
	} else {
		fail("证书参数不完整")
	}
	target := certFolder(k, n)
	m.checkPrivate("/etc/kat/" + k)
	m.checkPrivate(target)
	if item != nil {
		for _, v := range array(item.Data["inbounds"]) {
			other := object(v)
			if other["name"] != n && strings.Contains(string(encode(other)), target+"/") {
				fail("证书被其它入站引用，拒绝更换共享材料")
			}
		}
	}
	in["tls"] = obj{"cert": target + "/cert.pem", "key": target + "/key.pem"}
	r.Materials = []material{{Path: m.owned(target + "/cert.pem"), Value: cert, Mode: 0644}, {Path: m.owned(target + "/key.pem"), Value: key, Mode: 0600}}
	folder := m.scratch()
	cp, kp := filepath.Join(folder, "cert.pem"), filepath.Join(folder, "key.pem")
	writeNew(cp, cert, 0644)
	writeNew(kp, key, 0600)
	r.Check = object(clone(in))
	r.Check["tls"] = obj{"cert": cp, "key": kp}
	r.External[cp] = true
	r.External[kp] = true
	r.Sums = hash(cert) + " " + hash(key)
	return r
}
