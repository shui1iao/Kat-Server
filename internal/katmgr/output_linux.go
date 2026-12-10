//go:build linux

package katmgr

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (m *manager) paint(code, value string) string {
	if os.Getenv("NO_COLOR") != "" {
		return value
	}
	if f, ok := m.out.(interface{ Fd() uintptr }); ok && isTerminalFD(f.Fd()) {
		return "\033[0;" + code + "m" + value + "\033[0m"
	}
	return value
}
func compact(v any) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	must(e.Encode(v))
	return strings.TrimSuffix(b.String(), "\n")
}
func quote(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }
func uriQuote(s string) string {
	var b strings.Builder
	const hex = "0123456789ABCDEF"
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-~", rune(c)) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}
func outputHost(s string) string {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
		require(strings.Contains(s, ":"))
	}
	if strings.Contains(s, "%") {
		fail("--host 必须是有效 IP 或 ASCII 域名")
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	e := attempt(func() { require(!regexp.MustCompile(`^[0-9.]+$`).MatchString(s)); domain(s) })
	if e != nil {
		fail("--host 必须是有效 IP 或 ASCII 域名")
	}
	return s
}
func (m *manager) host() string {
	if m.a.Host != "" {
		return m.a.Host
	}
	if !m.a.Offline {
		v := ""
		e := attempt(func() {
			v = strings.TrimSpace(string(httpGet(envOr("KAT_PUBLIC_IP_URL", "https://ipv4.icanhazip.com"), 256, 8*time.Second)))
			require(net.ParseIP(v) != nil && net.ParseIP(v).To4() != nil)
		})
		if e == nil {
			return v
		}
		fmt.Fprintln(m.err, "未能获取公网 IPv4，节点地址使用占位 <服务器IP>（可用 --host 指定）")
	}
	return "<服务器IP>"
}
func (m *manager) showAfter(k, n string, info nodeInfo) {
	if f, ok := m.out.(interface{ Fd() uintptr }); ok && isTerminalFD(f.Fd()) {
		m.display(k, m.host(), info)
	} else {
		fmt.Fprintln(m.out, "▶ 非终端输出已隐藏节点凭据；需要导出请显式使用 view "+k+" --name "+n)
	}
}
func orderedJSON(pairs ...any) string {
	s := []string{}
	for i := 0; i < len(pairs); i += 2 {
		s = append(s, compact(pairs[i])+":"+compact(pairs[i+1]))
	}
	return "{" + strings.Join(s, ",") + "}"
}
func (m *manager) display(k, host string, v nodeInfo) {
	text(host)
	address := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		address = "[" + host + "]"
	}
	p := strconv.Itoa(v.Port)
	pw := v.Password
	rule := m.paint("36", "------------------------------------------")
	field := func(k, v string) { fmt.Fprintln(m.out, k+": "+m.paint("32", v)) }
	line := func(k, v string) { fmt.Fprintln(m.out, k+":\n"+m.paint("32", v)) }
	mihomo := func(pairs ...any) { line("Mihomo", "  - "+orderedJSON(pairs...)) }
	fmt.Fprintln(m.out, rule)
	fmt.Fprintln(m.out, "Kat "+k+" 当前配置")
	field("地址", host)
	field("端口", p)
	if k == "socks5" {
		field("用户名", v.Username)
	}
	field("密码", pw)
	if (k == "anytls" || k == "trojan") && v.Manual {
		fmt.Fprintln(m.out, "⚠ 该TLS配置需自行按配置设置客户端；不生成 Surge/Mihomo/URI，不能据配置确认 ACME 已签发或推定验证策略")
		fmt.Fprintln(m.out, rule)
		return
	}
	switch k {
	case "ss":
		auth := v.Method + ":" + uriQuote(pw)
		if !strings.HasPrefix(v.Method, "2022-") {
			auth = base64.RawURLEncoding.EncodeToString([]byte(v.Method + ":" + pw))
		}
		surge := pw
		if !regexp.MustCompile(`^[A-Za-z0-9+/=._-]+$`).MatchString(pw) {
			surge = quote(pw)
		}
		field("加密", v.Method)
		line("Surge", "VPS = ss, "+address+", "+p+", encrypt-method="+v.Method+", password="+surge+", udp-relay=true")
		mihomo("name", "VPS", "type", "ss", "server", host, "port", v.Port, "cipher", v.Method, "password", pw, "udp", true)
		line("URI", "ss://"+auth+"@"+address+":"+p+"#VPS")
	case "anytls":
		line("Surge", "VPS = anytls, "+address+", "+p+", password="+compact(pw)+", skip-cert-verify=true, udp-relay=true")
		mihomo("name", "VPS", "server", host, "port", v.Port, "password", pw, "skip-cert-verify", true, "type", "anytls", "udp", true)
		line("URI", "anytls://"+uriQuote(pw)+"@"+address+":"+p+"?security=tls&type=tcp&allowInsecure=1&insecure=1#VPS")
	case "trojan":
		extra, query := ", skip-cert-verify=true", "allowInsecure=1&insecure=1"
		pairs := []any{"name", "VPS", "type", "trojan", "server", host, "port", v.Port, "password", pw}
		if v.Policy == "supplied" {
			field("证书", "自备证书，客户端校验证书，SNI "+v.SNI)
			extra = ", sni=" + v.SNI
			query = "sni=" + uriQuote(v.SNI)
			pairs = append(pairs, "sni", v.SNI)
		} else {
			field("证书", "自签证书，客户端需跳过证书校验")
			pairs = append(pairs, "skip-cert-verify", true)
		}
		line("Surge", "VPS = trojan, "+address+", "+p+", password="+quote(pw)+extra+", udp-relay=true")
		pairs = append(pairs, "udp", true)
		mihomo(pairs...)
		line("URI", "trojan://"+uriQuote(pw)+"@"+address+":"+p+"?security=tls&type=tcp&"+query+"#VPS")
	case "socks5":
		fmt.Fprintln(m.out, m.paint("35", warning))
		plain := regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
		creds := ", " + v.Username + ", " + pw
		if !plain.MatchString(v.Username) || !plain.MatchString(pw) {
			creds = ", username=" + quote(v.Username) + ", password=" + quote(pw)
		}
		line("Surge", "VPS = socks5, "+address+", "+p+creds+", udp-relay=true")
		mihomo("name", "VPS", "type", "socks5", "server", host, "port", v.Port, "username", v.Username, "password", pw, "udp", true)
		line("URI", "socks5://"+uriQuote(v.Username)+":"+uriQuote(pw)+"@"+address+":"+p+"#VPS")
	}
	fmt.Fprintln(m.out, rule)
}
func (m *manager) view() {
	m.noEdit()
	m.noKernel()
	legacy := m.legacyNames()
	if len(legacy) > 0 {
		fmt.Fprintln(m.out, "⚠ 旧布局只读展示；请运行 kat manage migrate")
		found := false
		for _, n := range legacy {
			item := m.legacyLoad(n)
			if (m.a.Kind == "" || m.a.Kind == item.Kind) && (m.a.Name == "" || m.a.Name == n) {
				found = true
				fmt.Fprintln(m.out, "▶ 旧入站 "+n)
				m.display(item.Kind, m.host(), item.Info)
			}
		}
		require(found)
		return
	}
	item := m.shared()
	if item == nil {
		fail("未安装 kat.service")
	}
	if m.a.Kind != "" { // Require selection even for view; unknown/manual entries remain readable.
		candidates := []obj{}
		for _, v := range array(item.Data["inbounds"]) {
			in := object(v)
			if kindOf(in) == m.a.Kind && (m.a.Name == "" || in["name"] == m.a.Name) {
				candidates = append(candidates, in)
			}
		}
		if len(candidates) == 0 {
			fail("未安装所选协议/入站")
		}
		if len(candidates) > 1 {
			names := []string{}
			for _, v := range candidates {
				names = append(names, str(v["name"]))
			}
			fail("同一协议有多个入站，请用 --name 选择：" + strings.Join(names, "、"))
		}
	}
	found := false
	for _, v := range array(item.Data["inbounds"]) {
		in := object(v)
		if m.a.Kind != "" && kindOf(in) != m.a.Kind || m.a.Name != "" && in["name"] != m.a.Name {
			continue
		}
		found = true
		label := "▶ 入站 " + str(in["name"])
		if !managedNameRE.MatchString(str(in["name"])) {
			label += "（名称不受管理支持，只读）"
		}
		fmt.Fprintln(m.out, label)
		err := attempt(func() { e := m.entry(item, in); m.display(e.Kind, m.host(), e.Info) })
		if err != nil {
			fmt.Fprintln(m.out, "⚠ 该入站无法生成节点信息（只读）；原配置保持不变")
		}
	}
	require(found)
}
func (m *manager) overview() {
	fmt.Fprintln(m.out, "============================================\n          Kat 内置管理 v"+m.version+"\n仓库: github.com/shui1iao/Kat-Server\n作者: shui1iao")
	e := attempt(func() {
		r := m.managedKernel(false)
		if r == nil {
			fmt.Fprintln(m.out, "内核版本：未安装")
		} else {
			fmt.Fprintln(m.out, "内核版本："+str(r["version"]))
		}
		legacy := m.legacyNames()
		if len(legacy) > 0 {
			fmt.Fprintln(m.out, "⚠ 旧布局只读；请运行 kat manage migrate")
			for _, n := range legacy {
				item := m.legacyLoad(n)
				fmt.Fprintf(m.out, "%s：%s 端口 %d\n", n, m.query("is-active", "kat-"+n+".service"), item.Info.Port)
			}
			return
		}
		item := m.shared()
		if item == nil {
			for _, k := range kinds {
				fmt.Fprintln(m.out, k+"：未安装")
			}
			return
		}
		state := m.query("is-active", "kat.service")
		for _, v := range array(item.Data["inbounds"]) {
			in := object(v)
			suffix := ""
			if attempt(func() { e := m.entry(item, in); require(!e.Info.Manual) }) != nil {
				suffix = "（只读：形状或 TLS 标记不受支持）"
			}
			if !managedNameRE.MatchString(str(in["name"])) {
				suffix = "（名称不受管理支持，只读）"
			}
			fmt.Fprintln(m.out, str(in["name"])+"："+state+" "+str(in["protocol"])+" "+str(in["listen"])+suffix)
		}
	})
	if e != nil {
		fmt.Fprintln(m.out, "异常："+e.Error())
		fail(e.Error())
	}
}
