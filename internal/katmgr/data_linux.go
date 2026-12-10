//go:build linux

// Package katmgr implements the root-only, on-disk Kat-Manager contract.
// Configuration values are retained as JSON, not round-tripped through kernel
// structs: omitted defaults and advanced options belong to the operator.
package katmgr

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	at "github.com/shui1iao/Kat/internal/anytls"
)

const maxBytes = 1 << 20
const rejected = "Kat 配置/单元不完整、不支持或后端冲突；已拒绝自动变更"
const binPath = "/usr/local/bin/kat"
const configPath = "/etc/kat/config.json"
const servicePath = "/etc/systemd/system/kat.service"
const statePath = "/var/lib/kat-manager"
const recordPath = statePath + "/kernel.json"
const lockPath = "/run/lock/kat-manager.lock"
const warning = "⚠ 注意：SOCKS5 不加密，流量（包括用户名和密码）在网络上是明文传输！"

var kinds = []string{"ss", "anytls", "trojan", "socks5"}
var protocols = map[string]string{"ss": "shadowsocks", "anytls": "anytls", "trojan": "trojan", "socks5": "socks5"}
var methods = []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}
var methodBytes = map[string]int{"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32, "2022-blake3-chacha20-poly1305": 32, "aes-128-gcm": 0, "aes-256-gcm": 0, "chacha20-ietf-poly1305": 0}
var systemDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}
var hexRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var safePathRE = regexp.MustCompile(`^/[A-Za-z0-9_./+\-]+$`)
var stampRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)

type obj = map[string]any
type failure string

func (f failure) Error() string { return string(f) }
func fail(s string)             { panic(failure(s)) }
func require(ok bool) {
	if !ok {
		fail(rejected)
	}
}
func must(e error) {
	if e != nil {
		fail(rejected)
	}
}
func object(v any) obj  { o, ok := v.(map[string]any); require(ok); return o }
func array(v any) []any { a, ok := v.([]any); require(ok); return a }
func str(v any) string  { s, ok := v.(string); require(ok); return s }
func has(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func shape(v any, required, optional []string) obj {
	o := object(v)
	for _, k := range required {
		_, ok := o[k]
		require(ok)
	}
	for k := range o {
		require(has(required, k) || has(optional, k))
	}
	return o
}
func strict(v any, required, optional []string) obj {
	o := shape(v, required, optional)
	for _, v := range o {
		require(v != nil)
	}
	return o
}
func text(v any) string {
	s := str(v)
	require(len(s) > 0 && len(s) <= 4096 && utf8.ValidString(s))
	for _, r := range s {
		require(r >= 32 && r != 127)
	}
	return s
}

var managedNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func managedName(s string) {
	if !managedNameRE.MatchString(s) {
		fail("入站名称不受管理支持：须为 1-64 字节的 ASCII 字母、数字、下划线、点或连字符，且以字母或数字开头")
	}
}
func name(v any) string {
	s := str(v)
	require(len(s) > 0 && len(s) <= 64 && utf8.ValidString(s) && strings.TrimSpace(s) == s)
	for _, r := range s {
		require(!unicode.IsControl(r))
	}
	return s
}
func domain(s string) {
	require(s != "")
	s = strings.TrimSuffix(s, ".")
	require(len(s) > 0 && len(s) <= 253)
	for _, p := range strings.Split(s, ".") {
		require(regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`).MatchString(p))
	}
}
func address(v any) (string, int) {
	s := text(v)
	h, p, e := net.SplitHostPort(s)
	must(e)
	require(!strings.Contains(h, "%") && net.ParseIP(h) != nil)
	require(strings.HasPrefix(s, "[") == strings.Contains(h, ":"))
	n := number(p, 65535)
	return h, n
}
func number(s string, max int) int {
	require(regexp.MustCompile(`^[0-9]+$`).MatchString(s))
	n, e := strconv.Atoi(s)
	must(e)
	require(n >= 1 && (max == 0 || n <= max))
	return n
}
func credential(method, password string) {
	text(password)
	n, ok := methodBytes[method]
	require(ok)
	if n > 0 {
		b, e := base64.StdEncoding.DecodeString(password)
		must(e)
		require(len(b) == n && base64.StdEncoding.EncodeToString(b) == password)
	}
}
func encode(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	must(e.Encode(v))
	require(b.Len() <= maxBytes)
	return b.Bytes()
}

// Decode recursively rather than accepting encoding/json's duplicate-key overwrite.
func loads(b []byte) any {
	require(len(b) <= maxBytes && utf8.Valid(b))
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v := decodeValue(d, 0)
	_, e := d.Token()
	require(e == io.EOF)
	return v
}
func decodeValue(d *json.Decoder, depth int) any {
	require(depth <= 128)
	t, e := d.Token()
	must(e)
	switch t {
	case json.Delim('{'):
		o := obj{}
		for d.More() {
			k, e := d.Token()
			must(e)
			s := str(k)
			_, exists := o[s]
			require(!exists)
			o[s] = decodeValue(d, depth+1)
		}
		t, e = d.Token()
		must(e)
		require(t == json.Delim('}'))
		return o
	case json.Delim('['):
		a := []any{}
		for d.More() {
			a = append(a, decodeValue(d, depth+1))
		}
		t, e = d.Token()
		must(e)
		require(t == json.Delim(']'))
		return a
	}
	return t
}
func clone(v any) any { return loads(encode(v)) }
func budget(v any, lo, hi int) {
	n, ok := v.(json.Number)
	require(ok)
	i, e := n.Int64()
	must(e)
	require(i == 0 || (i >= int64(lo) && i <= int64(hi)))
}
func duration(v any, lo, hi time.Duration) {
	d, e := time.ParseDuration(str(v))
	must(e)
	require(d == 0 || (d >= lo && d <= hi))
}
func kindOf(in obj) string {
	for k, p := range protocols {
		if in["protocol"] == p {
			return k
		}
	}
	return ""
}
func sharedConfig(v any) obj {
	o := object(v)
	a := array(o["inbounds"])
	require(len(a) > 0)
	seen := map[string]bool{}
	for _, v := range a {
		in := object(v)
		n := name(in["name"])
		require(!seen[n])
		seen[n] = true
	}
	return o
}

type nodeInfo struct {
	Host                                    string
	Port                                    int
	Password, Username, Method, Policy, SNI string
	TLS                                     obj
	Manual                                  bool
}

func node(kind string, in obj) nodeInfo {
	require(has(kinds, kind) && in["protocol"] == protocols[kind])
	h, p := address(in["listen"])
	n := nodeInfo{Host: h, Port: p}
	// Advanced inbound options are preserved; identity objects remain bounded.
	switch kind {
	case "ss":
		ss := shape(in["ss"], []string{"method"}, []string{"key", "password", "tcp_salts", "sessions", "salts_2017", "udp_rcvbuf_2017"})
		n.Method = text(ss["method"])
		field, other := "password", "key"
		if strings.HasPrefix(n.Method, "2022-") {
			field, other = "key", "password"
		}
		_, exists := ss[other]
		require(!exists)
		n.Password = text(ss[field])
		credential(n.Method, n.Password)
		for k, hi := range map[string]int{"tcp_salts": 1 << 20, "sessions": 1 << 20, "salts_2017": 32 << 20} {
			if v, ok := ss[k]; ok {
				budget(v, 0, hi)
			}
		}
		if v, ok := ss["udp_rcvbuf_2017"]; ok {
			x := strNumber(v)
			require(x == 0 || (x == 1048576 && !strings.HasPrefix(n.Method, "2022-")))
		}
	case "anytls":
		o := strict(in["anytls"], []string{"password"}, []string{"max_sessions", "max_streams", "session_streams", "stream_bytes", "session_bytes", "slow_timeout", "padding_scheme"})
		n.Password = text(o["password"])
		for k, r := range map[string][2]int{"max_sessions": {1, 65536}, "max_streams": {1, 65536}, "session_streams": {1, 64}, "stream_bytes": {65542, 4 << 20}, "session_bytes": {1, 16 << 20}} {
			if v, ok := o[k]; ok {
				budget(v, r[0], r[1])
			}
		}
		stream, session := int64(131072), int64(1048576)
		if v, ok := o["stream_bytes"]; ok && strNumber(v) != 0 {
			stream = strNumber(v)
		}
		if v, ok := o["session_bytes"]; ok && strNumber(v) != 0 {
			session = strNumber(v)
		}
		require(session >= stream)
		if v, ok := o["slow_timeout"]; ok {
			duration(v, time.Millisecond, time.Minute)
		}
		if v, ok := o["padding_scheme"]; ok {
			s := str(v)
			if s != "" {
				must(at.ValidatePaddingScheme(s, 4096))
			}
		}
		if v, ok := in["tls"]; ok {
			n.TLS = object(v)
		}
	case "trojan", "socks5":
		a := array(in["users"])
		require(len(a) == 1)
		fields := []string{"password"}
		if kind == "socks5" {
			fields = append(fields, "username")
		}
		u := strict(a[0], fields, nil)
		n.Password = text(u["password"])
		if kind == "socks5" {
			n.Username = text(u["username"])
			require(len(n.Username) <= 255 && len(n.Password) <= 255)
		} else {
			n.TLS = object(in["tls"])
		}
	}
	return n
}
func strNumber(v any) int64 {
	n, ok := v.(json.Number)
	require(ok)
	i, e := n.Int64()
	must(e)
	return i
}
func atLeast(v string, a, b, c int) bool {
	if !versionRE.MatchString(v) {
		return false
	}
	p := strings.Split(v, ".")
	want := []int{a, b, c}
	for i, s := range p {
		n, e := strconv.Atoi(s)
		if e != nil {
			return false
		}
		if n != want[i] {
			return n > want[i]
		}
	}
	return true
}

func unitText(digest string) string {
	return "# KatManagerSHA256=" + digest + "\n[Unit]\nDescription=Kat\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nUser=root\nExecStart=/usr/local/bin/kat run /etc/kat/config.json\nExecReload=/bin/kill -HUP $MAINPID\nRestart=on-failure\nRestartSec=3\nLimitNOFILE=1048576\n\n[Install]\nWantedBy=multi-user.target\n"
}
func marks(raw string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(raw, "\n") {
		if strings.HasPrefix(l, "# KatManager") {
			k, v, ok := strings.Cut(strings.TrimPrefix(l, "# KatManager"), "=")
			_, dup := m[k]
			require(ok && !dup)
			m[k] = v
		}
	}
	return m
}
func validateMarks(m map[string]string, kind string) {
	require(hexRE.MatchString(m["SHA256"]))
	for k, v := range m {
		switch k {
		case "SHA256":
		case "Adopted":
			require(stampRE.MatchString(v))
		case "TLS":
			require(kind == "anytls" && has([]string{"random-insecure", "legacy-insecure"}, v) || kind == "trojan" && has([]string{"supplied", "self-signed"}, v))
		case "SNI":
			require(kind == "trojan" && m["TLS"] == "supplied")
			domain(v)
			require(!strings.HasSuffix(v, "."))
		default:
			fail(rejected)
		}
	}
	if kind == "anytls" || kind == "trojan" {
		require(m["TLS"] != "")
	}
	if m["TLS"] == "supplied" {
		require(m["SNI"] != "")
	}
}
func unitBody(raw, config string, shared bool) string {
	require(len(raw) <= maxBytes)
	for _, r := range raw {
		require(r >= 32 || r == '\n' || r == '\t')
	}
	section := ""
	seen := map[string]bool{}
	binary := ""
	reload := false
	allowed := map[string][]string{"[Unit]": {"Description", "After", "Wants"}, "[Service]": {"Type", "User", "Group", "ExecStart", "Restart", "RestartSec", "LimitNOFILE"}, "[Install]": {"WantedBy"}}
	for _, l := range strings.Split(raw, "\n") {
		require(!strings.HasSuffix(l, "\\"))
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "[") {
			_, ok := allowed[l]
			require(ok)
			section = l
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		require(ok && !seen[k])
		seen[k] = true
		if k == "ExecReload" && shared {
			require(section == "[Service]" && v == "/bin/kill -HUP $MAINPID")
			reload = true
			continue
		}
		require(has(allowed[section], k))
		if k == "ExecStart" {
			require(regexp.MustCompile(`^[A-Za-z0-9_./+ \t-]+$`).MatchString(v))
			args := strings.Fields(v)
			require(len(args) == 3 && safePathRE.MatchString(args[0]) && !dotdot(args[0]) && args[1] == "run" && args[2] == config)
			binary = args[0]
			if shared {
				require(v == binPath+" run "+configPath)
			}
		}
	}
	require(binary != "" && (!shared || reload))
	return binary
}
func sharedUnit(raw string) string {
	require(unitBody(raw, configPath, true) == binPath)
	m := marks(raw)
	global := map[string]string{}
	scoped := map[string]map[string]string{}
	for k, v := range m {
		if k == "SHA256" || k == "Adopted" {
			global[k] = v
			continue
		}
		f, n, ok := strings.Cut(k, ".")
		require(ok && has([]string{"TLS", "SNI", "Adopted"}, f))
		name(n)
		if scoped[n] == nil {
			scoped[n] = map[string]string{}
		}
		scoped[n][f] = v
	}
	validateMarks(global, "ss")
	for _, m := range scoped {
		if p, ok := m["TLS"]; ok {
			require(has([]string{"random-insecure", "legacy-insecure", "self-signed", "supplied"}, p))
		}
		if s, ok := m["SNI"]; ok {
			require(m["TLS"] == "supplied")
			domain(s)
			require(!strings.HasSuffix(s, "."))
		}
		if m["TLS"] == "supplied" {
			require(m["SNI"] != "")
		}
		if s, ok := m["Adopted"]; ok {
			require(stampRE.MatchString(s))
		}
	}
	return global["SHA256"]
}
func scopedMarks(raw, n string) map[string]string {
	m := map[string]string{}
	for k, v := range marks(raw) {
		if k == "SHA256" {
			m[k] = v
		}
		if f, s, ok := strings.Cut(k, "."); ok && s == n {
			m[f] = v
		}
	}
	return m
}
func certSums(raw, n string, legacy bool) string {
	prefix := "# Kat-Cert-Files-SHA256"
	if !legacy {
		prefix += "." + n
	}
	prefix += "="
	s := ""
	for _, l := range strings.Split(raw, "\n") {
		if strings.HasPrefix(l, prefix) {
			require(s == "")
			s = strings.TrimPrefix(l, prefix)
			p := strings.Split(s, " ")
			require(len(p) == 2 && hexRE.MatchString(p[0]) && hexRE.MatchString(p[1]))
		}
	}
	return s
}
func replaceMarks(raw, n, policy, sni, sums string, remove bool) string {
	lines := []string{}
	prefixes := []string{"# KatManagerTLS.", "# KatManagerSNI.", "# Kat-Cert-Files-SHA256."}
	if remove {
		prefixes = append(prefixes, "# KatManagerAdopted.")
	}
	for _, l := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		skip := false
		for _, p := range prefixes {
			skip = skip || strings.HasPrefix(l, p+n+"=")
		}
		if !skip {
			lines = append(lines, l)
		}
	}
	head := ""
	if policy != "" {
		head += "# KatManagerTLS." + n + "=" + policy + "\n"
	}
	if sni != "" {
		head += "# KatManagerSNI." + n + "=" + sni + "\n"
	}
	if sums != "" {
		head += "# Kat-Cert-Files-SHA256." + n + "=" + sums + "\n"
	}
	raw = head + strings.Join(lines, "\n") + "\n"
	sharedUnit(raw)
	return raw
}
func dotdot(p string) bool { return has(strings.Split(p, "/"), "..") }
