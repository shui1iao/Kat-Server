//go:build linux

package katmgr

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const defaultPadding = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"

func TestM1AnyTLSPaddingValidated(t *testing.T) {
	for _, s := range []string{defaultPadding, ""} {
		node("anytls", obj{"protocol": "anytls", "listen": "0.0.0.0:443", "anytls": obj{"password": "secret-password", "padding_scheme": s}})
	}
	for _, s := range []any{"0=30-30", "stop=2\n2=10-20", "stop=2\n0=c", "stop=2\n0=30-10", "stop=2\n0=30-30\n00=30-30", "stop=2\n0=30-30\n+0=30-30", "stop=3\n1=10-20\n01=20-30", "stop=2\nstop=2\n0=30-30", "stop=2\n0=" + strings.Repeat("1", 4100) + "-2", nil, 123} {
		assert(t, attempt(func() {
			node("anytls", obj{"protocol": "anytls", "listen": "0.0.0.0:443", "anytls": obj{"password": "secret", "padding_scheme": s}})
		}) != nil, s)
	}
}
func TestM3DNSAndRemovedClientBlocks(t *testing.T) {
	h := newHarness(t)
	m := h.manager("status")
	defer m.close()
	data := obj{"dns": obj{"servers": []any{"udp://8.8.8.8:53", "UDP://9.9.9.9:53", "Tcp://1.0.0.1:53", "HTTPS://1.1.1.1/dns-query"}, "cache_entries": 512}, "inbounds": []any{obj{"name": "socks5", "protocol": "socks5", "listen": "127.0.0.1:1080", "users": []any{obj{"username": "u", "password": "p"}}}}}
	m.check("", data, nil)
	for _, bad := range []any{obj{"server": "8.8.8.8", "servers": []any{"1.1.1.1"}}, obj{"servers": []any{}}, obj{"servers": []any{"system"}}, obj{"servers": []any{"TLS://1.1.1.1:853"}}, obj{"server": "system", "cache_entries": 64}, nil} {
		copy := object(clone(data))
		copy["dns"] = bad
		assert(t, attempt(func() { m.check("", copy, nil) }) != nil)
	}
	for _, k := range []string{"routing", "outbounds", "groups", "providers", "rule_sets", "geoip", "geosite", "asn"} {
		copy := object(clone(data))
		copy[k] = obj{}
		assert(t, attempt(func() { m.check("", copy, nil) }) != nil)
	}
}
func TestM2CertbotKeyContainmentAndMalformedTLS(t *testing.T) {
	h := newHarness(t)
	m := h.manager("status")
	defer m.close()
	cert, key := selfSigned()
	archive, live := "/etc/letsencrypt/archive/example.com", "/etc/letsencrypt/live/example.com"
	put(t, h.path(archive+"/cert1.pem"), cert, 0644)
	put(t, h.path(archive+"/key1.pem"), key, 0600)
	os.MkdirAll(h.path(live), 0755)
	os.Symlink("../../archive/example.com/cert1.pem", h.path(live+"/cert.pem"))
	os.Symlink("../../archive/example.com/key1.pem", h.path(live+"/key.pem"))
	in := obj{"name": "anytls", "protocol": "anytls", "listen": "0.0.0.0:443", "anytls": obj{"password": "pw"}, "tls": obj{"cert": live + "/cert.pem", "key": live + "/key.pem"}}
	data := obj{"inbounds": []any{in}}
	m.check("", data, nil)
	os.Chmod(h.path(archive+"/key1.pem"), 0644)
	assert(t, attempt(func() { m.check("", data, nil) }) != nil)
	data["inbounds"] = append([]any{obj{"name": "socks5", "protocol": "socks5", "listen": "127.0.0.1:1080", "users": []any{obj{"username": "u", "password": "p"}}}}, in)
	assert(t, attempt(func() { m.check("", data, nil) }) != nil)
	os.Chmod(h.path(archive+"/key1.pem"), 0600)
	for _, mode := range []os.FileMode{0777, os.ModeSticky | 0777} {
		os.Chmod(h.path(live), mode)
		assert(t, attempt(func() { m.check("", data, nil) }) != nil)
		os.Chmod(h.path(live), 0755)
	}
	data["inbounds"] = []any{in}
	for _, tls := range []any{"not-a-dict", obj{"certificates": "not-a-list"}, obj{"certificates": []any{123}}, obj{"certificates": []any{obj{"cert": live + "/cert.pem"}}}, obj{"cert": "", "key": live + "/key.pem"}} {
		copy := object(clone(data))
		object(array(copy["inbounds"])[0])["tls"] = tls
		assert(t, attempt(func() { m.check("", copy, nil) }) != nil)
	}
}
func TestWeakCertificateMaterialRefused(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 1024)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "weak"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	c := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	k := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	assert(t, attempt(func() { certificate(c, k) }) != nil)
}
func TestNativeHelpersNoPythonDependency(t *testing.T) {
	paths, _ := filepath.Glob("*_linux.go")
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		s := string(read(t, p))
		for _, command := range []string{"\"python\"", "\"python3\"", "\"openssl\""} {
			assert(t, !strings.Contains(s, command), p)
		}
	}
	cert, key := selfSigned()
	certificate(cert, key)
	assert(t, certificateMode(cert) == "self-signed")
}
func TestExistingUnsupportedNamesReadOnly(t *testing.T) {
	h := newHarness(t)
	h.install("socks5", 51001)
	d := h.data()
	in := object(array(d["inbounds"])[0])
	in["name"] = "台北=x y"
	put(t, h.path(configPath), encode(d), 0600)
	assert(t, strings.Contains(h.call(true, "status"), "名称不受管理支持，只读"))
	for _, args := range [][]string{{"modify", "socks5", "--name", "台北=x y", "--port", "51002"}, {"uninstall", "socks5", "--name", "台北=x y"}} {
		assert(t, strings.Contains(h.call(false, args...), "名称不受管理支持，只读"))
	}
	h.install("ss", 51003)
	eq(t, array(h.data()["inbounds"])[0], in)
}
func TestMigrationRejectsUnsafeDerivedName(t *testing.T) {
	h := newHarness(t)
	h.legacy(false)
	p := h.path("/etc/systemd/system/kat-anytls.service")
	os.Rename(p, h.path("/etc/systemd/system/kat-anytls=x.service"))
	h.call(false, "migrate")
	assert(t, !strings.Contains(h.calls(), "ctl stop"))
}
func TestSourceSHAWrapperSeam(t *testing.T) {
	h := newHarness(t)
	m := h.manager("install", "ss", "--port", "51001")
	defer m.close()
	t.Setenv("KAT_MANAGE_SOURCE_SHA256", fileHash(h.binary))
	m.sourceSHA()
	assert(t, m.a.SHA256 == fileHash(h.binary))
	m.run()
	m.a.SHA256 = strings.Repeat("0", 64)
	assert(t, attempt(m.sourceSHA) != nil)
	m.a.SHA256 = ""
	t.Setenv("KAT_MANAGE_SOURCE_SHA256", strings.Repeat("0", 64))
	assert(t, attempt(m.sourceSHA) != nil)
}
func TestDuplicateJSONAndBounds(t *testing.T) {
	for _, s := range []string{`{"x":1,"x":2}`, `{"x":{"a":1,"a":2}}`, `{"x":NaN}`, `{"x":1} true`, strings.Repeat(" ", maxBytes+1)} {
		assert(t, attempt(func() { loads([]byte(s)) }) != nil)
	}
	for _, s := range []string{"", "x\n", "\x00", strings.Repeat("x", 4097)} {
		assert(t, attempt(func() { text(s) }) != nil)
	}
	for _, s := range []string{"localhost:80", "::1:80", "[127.0.0.1]:80", "0.0.0.0:0", "[::%eth0]:80"} {
		assert(t, attempt(func() { address(s) }) != nil)
	}
}
func TestNodeFormatsAndEscaping(t *testing.T) {
	h := newHarness(t)
	m := h.manager("status")
	defer m.close()
	pw := `a/b @:#%"\`
	for _, k := range kinds {
		h.out.Reset()
		v := nodeInfo{Port: 443, Password: pw, Username: `u,s"\`, Method: "aes-128-gcm", Policy: "self-signed"}
		m.display(k, "2001:db8::1", v)
		s := h.out.String()
		assert(t, strings.Contains(s, "[2001:db8::1]") && strings.Contains(s, `"udp":true`))
		if k != "ss" {
			assert(t, strings.Contains(s, uriQuote(pw)))
		}
		if k == "socks5" {
			assert(t, strings.Contains(s, warning) && strings.Contains(s, `username="`))
		}
		assert(t, strings.Contains(s, `\"`) && strings.Contains(s, `\\`))
	}
	h.out.Reset()
	m.display("ss", "example.com", nodeInfo{Port: 443, Password: "AAECAwQFBgcICQoLDA0ODw==", Method: methods[0]})
	assert(t, strings.Contains(h.out.String(), "ss://2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw%3D%3D@example.com:443#VPS"))
}
func TestMultipleTLSMaterialsIndependent(t *testing.T) {
	h := newHarness(t)
	h.install("trojan", 51001)
	h.install("trojan", 51002)
	a := array(h.data()["inbounds"])
	first := str(object(object(a[0])["tls"])["key"])
	second := str(object(object(a[1])["tls"])["key"])
	assert(t, first != second)
	old := read(t, h.path(first))
	cp, kp := h.cert()
	h.call(true, "modify", "trojan", "--name", "trojan-2", "--cert", cp, "--key", kp)
	assert(t, bytes.Equal(old, read(t, h.path(first))))
	h.call(true, "uninstall", "trojan", "--name", "trojan-2", "--purge")
	assert(t, !trace(h.path(second)) && trace(h.path(first)))
}
func TestSuppliedCertificateSNI(t *testing.T) {
	h := newHarness(t)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "node.example.com"}, DNSNames: []string{"node.example.com"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	cp, kp := filepath.Join(h.base, "cert.pem"), filepath.Join(h.base, "key.pem")
	put(t, cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
	put(t, kp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0600)
	rec := newTTYRecorder(t)
	h.sink = rec
	h.call(true, "install", "trojan", "--port", "51001", "--cert", cp, "--key", kp, "--binary", h.binary, "--sha256", fileHash(h.binary))
	assert(t, strings.Contains(rec.String(), "sni=node.example.com") && !strings.Contains(rec.String(), "allowInsecure"))
	rec.Reset()
	h.call(true, "modify", "trojan", "--port", "51002")
	assert(t, strings.Contains(rec.String(), "sni=node.example.com") && !strings.Contains(rec.String(), "allowInsecure"))
	h.sink = nil
	out := h.call(true, "view", "trojan")
	assert(t, strings.Contains(out, "sni=node.example.com") && !strings.Contains(out, "allowInsecure"))
	h.call(false, "modify", "trojan", "--sni", "not-covered.example.com")
}
func TestReleaseSidecarVerification(t *testing.T) {
	h := newHarness(t)
	binary := read(t, h.binary)
	bad := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/latest":
			io.WriteString(w, `{"tag_name":"v0.9.0"}`)
		case strings.HasSuffix(r.URL.Path, ".sha256"):
			asset := "kat-0.9.0-linux-amd64"
			if bad {
				asset = "wrong"
			}
			fmt.Fprintf(w, "%s  %s\n", hash(binary), asset)
		default:
			w.Write(binary)
		}
	}))
	defer server.Close()
	t.Setenv("KAT_RELEASE_LATEST_URL", server.URL+"/latest")
	t.Setenv("KAT_RELEASE_BASE_URL", server.URL)
	m := h.manager("update")
	defer m.close()
	c := m.candidate()
	assert(t, c.Version == "0.9.0" && c.Digest == hash(binary))
	bad = true
	assert(t, attempt(func() { m.candidate() }) != nil)
}
func TestDualStackRealReachability(t *testing.T) {
	h := newHarness(t)
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	m := h.manager("status")
	defer m.close()
	put(t, h.path("/proc/net/tcp6"), []byte(fmt.Sprintf("header\n0: %s:%04X %s:0000 0A 0 0 0 0 0 1234\n", strings.Repeat("0", 32), port, strings.Repeat("0", 32))), 0644)
	os.MkdirAll(h.path("/proc/99/fd"), 0755)
	os.Symlink("socket:[1234]", h.path("/proc/99/fd/7"))
	assert(t, m.listening("99", "0.0.0.0", port, false))
}
