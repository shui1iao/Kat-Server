//go:build linux

package katmgr

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func (m *manager) noEdit() {
	a := m.a
	if a.Listen != "" || a.Port != 0 || a.Method != "" || a.CredentialFile != "" || a.Credential != nil || a.Username != "" || a.Cert != "" || a.Key != "" || a.SNI != "" || a.TLSPolicy != "" || a.Ack {
		fail("该动作不接受修改类参数")
	}
}
func (m *manager) noKernel() {
	if m.a.Binary != "" || m.a.SHA256 != "" || m.a.Version != "" {
		fail("该动作不接受 --version/--binary/--sha256")
	}
}
func (m *manager) optionKinds() {
	a := m.a
	k := a.Kind
	if a.Method != "" && k != "ss" {
		fail("--method 只适用于 ss")
	}
	if a.Username != "" && k != "socks5" {
		fail("--username 只适用于 socks5")
	}
	if (a.Cert != "" || a.Key != "") && k != "anytls" && k != "trojan" {
		fail("--cert/--key 只适用于 anytls、trojan")
	}
	if (a.TLSPolicy != "" || a.Ack) && k != "anytls" {
		fail("--tls-policy/--ack-certificate-change 只适用于 anytls")
	}
	if a.SNI != "" && k != "trojan" {
		fail("--sni 只适用于 trojan")
	}
}
func (m *manager) credentialInput() *string {
	if m.a.CredentialFile != "" {
		s := string(secret(m.a.CredentialFile))
		return &s
	}
	return m.a.Credential
}
func (m *manager) install() {
	a, k := m.a, m.a.Kind
	m.checkPrivate("/etc/kat")
	m.optionKinds()
	item := m.shared()
	names := map[string]bool{}
	kindExists := false
	if item != nil {
		for _, v := range array(item.Data["inbounds"]) {
			names[name(object(v)["name"])] = true
			if kindOf(object(v)) == k {
				kindExists = true
			}
		}
	}
	n := a.Name
	if n == "" {
		n = k
		if kindExists || names[n] {
			for i := 2; ; i++ {
				n = k + "-" + strconv.Itoa(i)
				if !names[n] {
					break
				}
			}
		}
	}
	managedName(n)
	if names[n] {
		fail("入站名已存在；请用 modify 或另选 --name")
	}
	m.refuseForeign(k)
	if a.Listen != "" && a.Port != 0 {
		fail("--listen 与 --port 只能给一个")
	}
	addr := a.Listen
	if addr == "" {
		p := a.Port
		if p == 0 {
			p = m.randomPort()
		}
		addr = joinAddress("0.0.0.0", p)
	}
	_, p := address(addr)
	m.freePort(p, k, "")
	method := a.Method
	if k == "ss" && method == "" {
		method = methods[0]
	}
	password := m.credentialInput()
	if password == nil {
		s := randomCredential(k, method)
		password = &s
	}
	in := obj{"name": n, "protocol": protocols[k], "listen": addr}
	switch k {
	case "ss":
		credential(method, *password)
		field := "password"
		if strings.HasPrefix(method, "2022-") {
			field = "key"
		}
		in["ss"] = obj{"method": method, field: *password}
	case "anytls":
		text(*password)
		in["anytls"] = obj{"password": *password}
	case "trojan":
		text(*password)
		in["users"] = []any{obj{"password": *password}}
	case "socks5":
		text(*password)
		u := a.Username
		if u == "" {
			u = "kat" + randomChars("abcdefghijklmnopqrstuvwxyz0123456789", 7)
		}
		text(u)
		require(len(u) <= 255 && len(*password) <= 255)
		in["users"] = []any{obj{"username": u, "password": *password}}
	}
	tls := tlsChange{Check: in}
	if k == "anytls" || k == "trojan" {
		tls = m.prepareTLS(k, n, in, true, item)
	}
	for _, v := range tls.Materials {
		if trace(v.Path) {
			fail("证书材料已存在；安装不会覆盖，请人工检查或使用 modify")
		}
	}
	node(k, in)
	c, r, fresh := m.acquire()
	if !atLeast(c.Version, 0, 8, 4) {
		fail("新布局需要 Kat ≥ 0.8.4；请先更新内核")
	}
	data := obj{"inbounds": []any{in}, "limits": obj{"tcp_idle": "5m", "udp_idle": "5m"}}
	raw := unitText(c.Digest)
	if item != nil {
		data = object(clone(item.Data))
		data["inbounds"] = append(array(data["inbounds"]), in)
		raw = item.Raw
	}
	raw = replaceMarks(raw, n, tls.Policy, tls.SNI, tls.Sums, false)
	checked := object(clone(data))
	ins := array(checked["inbounds"])
	ins[len(ins)-1] = tls.Check
	m.check(c.Path, checked, tls.External)
	m.prepareState()
	created := []string{}
	e := attempt(func() {
		if fresh {
			m.makeDir("/usr/local/bin", 0755, &created)
			m.makeDir(statePath, 0700, &created)
			staged := m.place(c)
			defer os.Remove(staged)
			must(os.Link(staged, m.owned(binPath)))
			created = append(created, m.owned(binPath))
			m.fault("install-kernel-record")
			m.writeRecord(r)
			created = append(created, m.owned(recordPath))
		}
		m.makeDir("/etc/kat", 0700, &created)
		m.makeDir("/etc/systemd/system", 0755, &created)
		if item != nil {
			m.apply(data, raw, "install", tls.Materials, checked, tls.External)
			return
		}
		for _, v := range tls.Materials {
			m.makeDir(m.shownDir(v.Path), 0700, &created)
			writeNew(v.Path, v.Value, v.Mode)
			created = append(created, v.Path)
		}
		writeNew(m.owned(configPath), encode(data), 0600)
		created = append(created, m.owned(configPath))
		m.fault("install-write-unit")
		writeNew(m.owned(servicePath), []byte(raw), 0644)
		created = append(created, m.owned(servicePath))
		m.ctl(true, "daemon-reload")
		m.effective("kat.service", true)
	})
	if e != nil {
		ok := m.undo(created)
		m.ctl(false, "daemon-reload")
		if !ok {
			fail("安装未完成；撤销存在残留，请人工检查")
		}
		fail("安装未完成；已撤销本次写入")
	}
	if item == nil {
		started := attempt(func() { m.ctl(true, "enable", "--now", "kat.service"); require(m.waitActive("kat.service")) })
		if started != nil {
			m.managedUnit(false)
			if !m.ctl(false, "disable", "--now", "kat.service") {
				fail("安装启动失败且无法确认已停用；保留受管文件")
			}
			ok := m.undo(created)
			m.ctl(false, "daemon-reload")
			if !ok {
				fail("安装启动失败；残留文件请人工检查")
			}
			fail("安装启动失败；已撤销本次写入")
		}
		fmt.Fprintln(m.out, "✓ 已安装并启动 kat.service")
	} else {
		fmt.Fprintln(m.out, "✓ 已追加入站 "+n+" 并 reload kat.service")
	}
	final := m.entry(&installation{Data: data, Raw: raw, Digest: c.Digest}, in)
	m.showAfter(k, n, final.Info)
}
func (m *manager) shownDir(p string) string { i := strings.LastIndex(p, "/"); return m.shown(p[:i]) }
func replaceInbound(data obj, n string, in obj) {
	a := array(data["inbounds"])
	for i, v := range a {
		if object(v)["name"] == n {
			a[i] = in
			return
		}
	}
	fail(rejected)
}
func (m *manager) modify() {
	m.noKernel()
	m.optionKinds()
	a := m.a
	k := a.Kind
	if a.Listen != "" && a.Port != 0 {
		fail("--listen 与 --port 只能给一个")
	}
	password := m.credentialInput()
	tlsChangeNeeded := a.Cert != "" || a.Key != "" || a.SNI != "" || a.TLSPolicy != "" || a.Ack
	if a.Listen == "" && a.Port == 0 && a.Method == "" && password == nil && a.Username == "" && !tlsChangeNeeded {
		fail("modify 需要至少一个修改项：--port / --listen / --credential-file")
	}
	item := m.shared()
	e := m.selectEntry(item)
	in := object(clone(e.In))
	if a.Listen != "" {
		in["listen"] = a.Listen
	} else if a.Port != 0 {
		in["listen"] = joinAddress(e.Info.Host, a.Port)
	}
	_, p := address(in["listen"])
	if p != e.Info.Port {
		m.freePort(p, k, e.Name)
	}
	if k == "ss" {
		ss := object(in["ss"])
		method := e.Info.Method
		if a.Method != "" {
			method = a.Method
		}
		if method != e.Info.Method && password == nil {
			fail("更换 SS 加密方式时必须同时用 --credential-file 给出新密钥/密码")
		}
		pw := e.Info.Password
		if password != nil {
			pw = *password
		}
		credential(method, pw)
		delete(ss, "key")
		delete(ss, "password")
		ss["method"] = method
		field := "password"
		if strings.HasPrefix(method, "2022-") {
			field = "key"
		}
		ss[field] = pw
	} else {
		if password != nil {
			if k == "anytls" {
				object(in["anytls"])["password"] = *password
			} else {
				object(array(in["users"])[0])["password"] = *password
			}
		}
		if k == "socks5" && a.Username != "" {
			object(array(in["users"])[0])["username"] = a.Username
		}
	}
	raw := item.Raw
	tls := tlsChange{Check: in}
	if tlsChangeNeeded {
		tls = m.prepareTLS(k, e.Name, in, false, item)
		raw = replaceMarks(raw, e.Name, tls.Policy, tls.SNI, tls.Sums, false)
	}
	node(k, in)
	data := object(clone(item.Data))
	replaceInbound(data, e.Name, in)
	checked := object(clone(data))
	replaceInbound(checked, e.Name, tls.Check)
	m.apply(data, raw, "modify", tls.Materials, checked, tls.External)
	fmt.Fprintln(m.out, "✓ 配置已更新，kat.service 已原子 reload（未重启）")
	final := m.entry(&installation{Data: data, Raw: raw, Digest: item.Digest}, in)
	m.showAfter(k, e.Name, final.Info)
}
func (m *manager) prune(p string) {
	folder := m.owned(p)
	if trace(folder) && os.Remove(folder) != nil {
		fmt.Fprintln(m.out, "⚠ 目录非空或无法清理，已保留："+p)
	}
}
func (m *manager) certificateItems(item *installation, e entry) []string {
	if e.Kind != "trojan" && e.Kind != "anytls" {
		return nil
	}
	sums := certSums(item.Raw, e.Name, false)
	if sums == "" {
		fmt.Fprintln(m.out, "⚠ 无安装时证书摘要，保留证书材料")
		return nil
	}
	tls := e.Info.TLS
	if tls == nil {
		return nil
	}
	parts := strings.Split(sums, " ")
	files := []string{}
	for i, f := range []string{"cert", "key"} {
		p := str(tls[f]) // Only fixed manager paths with evidence may be purged.
		expected := certFolder(e.Kind, e.Name) + "/" + f + ".pem"
		if p != expected {
			continue
		}
		m.checkPrivate(certFolder(e.Kind, e.Name))
		path := m.owned(p)
		if trace(path) && fileHash(path) == parts[i] {
			files = append(files, path)
		} else if trace(path) {
			fmt.Fprintln(m.out, "⚠ 证书材料已变化，已保留："+p)
		}
	}
	return files
}
func (m *manager) uninstall() {
	m.noEdit()
	m.noKernel()
	item := m.shared()
	e := m.selectEntry(item)
	data := object(clone(item.Data))
	a := []any{}
	for _, v := range array(data["inbounds"]) {
		if object(v)["name"] != e.Name {
			a = append(a, v)
		}
	}
	data["inbounds"] = a
	raw := replaceMarks(item.Raw, e.Name, "", "", "", true)
	purge := m.a.Purge
	if !purge && m.interactive() {
		s := m.ask("是否删除证书及最后一个入站的共享内核？[y/N]: ", false)
		purge = strings.EqualFold(s, "y") || strings.EqualFold(s, "yes")
	}
	files := []string{}
	if purge {
		files = m.certificateItems(item, e)
	}
	if len(a) > 0 {
		m.apply(data, raw, "uninstall", nil, nil, nil)
	} else {
		state := m.unitState("kat.service")
		oldConfig := secret(m.owned(configPath))
		oldUnit := readOwned(m.owned(servicePath))
		err := attempt(func() {
			m.ctl(true, "stop", "kat.service")
			m.ctl(true, "disable", "kat.service")
			m.fault("uninstall-stash")
			must(os.Remove(m.owned(servicePath)))
			must(os.Remove(m.owned(configPath)))
			m.ctl(true, "daemon-reload")
		})
		if err != nil {
			atomicWrite(m.owned(servicePath), oldUnit, 0644)
			atomicWrite(m.owned(configPath), oldConfig, 0600)
			if !m.restore("kat.service", state, false) {
				fail("卸载失败；回滚不完整，请人工检查上述实际服务状态")
			}
			fail("卸载失败；已恢复原状态")
		}
	}
	for _, p := range files {
		if m.materialReferenced(data, "", m.shown(p)) {
			fmt.Fprintln(m.out, "⚠ 材料仍被引用或无法确认引用身份，已保留："+m.shown(p))
		} else {
			must(os.Remove(p))
		}
	}
	if purge && (e.Kind == "anytls" || e.Kind == "trojan") {
		m.prune(certFolder(e.Kind, e.Name))
	}
	if purge && len(a) == 0 {
		m.removeKernel(item.Digest)
		m.prune(statePath)
		m.prune("/etc/kat")
	}
	fmt.Fprintln(m.out, "✓ 已删除入站 "+e.Name)
	if len(a) == 0 {
		fmt.Fprintln(m.out, "✓ 已停止并删除 kat.service 和 config.json")
	}
	if !purge {
		fmt.Fprintln(m.out, "▶ 已保留证书与共享内核")
	}
}
func (m *manager) serviceAction() {
	m.noEdit()
	m.noKernel()
	if m.a.Kind != "" {
		fmt.Fprintln(m.out, "⚠ 此操作会影响所有协议（整个 kat.service）")
	}
	if m.shared() == nil {
		fail("未安装 kat.service")
	}
	m.ctl(true, m.a.Action, "kat.service")
	if m.a.Action != "stop" && !m.waitActive("kat.service") {
		fail("kat.service 未能进入 active；请查看 journalctl -u kat.service")
	}
	fmt.Fprintln(m.out, "✓ kat.service 操作完成")
}
func (m *manager) logs() {
	m.noEdit()
	m.noKernel()
	names := m.legacyNames()
	args := []string{}
	if len(names) > 0 {
		for _, n := range names {
			if m.a.Kind == "" || n == m.a.Kind {
				m.legacyOwned(n)
				args = append(args, "--unit", "kat-"+n+".service")
			}
		}
		if len(args) == 0 {
			fail("未安装所选旧协议，没有可定位的受管日志")
		}
	} else {
		raw, _ := m.managedUnit(false)
		if raw == "" {
			fail("未安装 kat.service")
		}
		args = []string{"--unit", "kat.service"}
	}
	lines := m.a.Lines
	if lines == 0 {
		lines = 100
	}
	args = append(args, "--lines", strconv.Itoa(lines), "--no-pager")
	if m.a.Follow {
		args = append(args, "--follow")
	}
	prog := "journalctl"
	if m.a.Offline {
		fmt.Fprintln(m.out, "OFFLINE journalctl "+strings.Join(args, " "))
		if m.journal == "" {
			return
		}
		prog = m.journal
	}
	timeout := 30 * time.Second
	if m.a.Follow {
		timeout = 365 * 24 * time.Hour
	}
	_, e := runCommand(timeout, prog, args, m.out, m.err)
	if e != nil {
		fail("journalctl 查看受管单位日志失败；未修改配置或服务")
	}
}
