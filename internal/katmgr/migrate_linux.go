//go:build linux

package katmgr

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type legacyEntry struct {
	Name, Kind, Raw, Digest string
	Data                    obj
	Info                    nodeInfo
}

func (m *manager) legacyNames() []string {
	names := map[string]bool{}
	for _, d := range systemDirs {
		paths, _ := filepath.Glob(m.t(d + "/kat-*.service"))
		for _, p := range paths {
			raw := string(readOwned(p))
			for _, l := range strings.Split(raw, "\n") {
				if strings.HasPrefix(l, "# KatManager") {
					n := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "kat-"), ".service")
					require(regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`).MatchString(n))
					names[n] = true
				}
			}
		}
	}
	a := []string{}
	for n := range names {
		a = append(a, n)
	}
	sort.Strings(a)
	return a
}
func (m *manager) refuseForeign(k string) {
	for _, d := range systemDirs {
		for _, s := range []string{".service", ".service.d"} {
			if trace(m.t(d + "/kat-" + k + s)) {
				fail("Kat " + k + " 已存在（非本脚本安装）；不接管、不覆盖，未做任何改动")
			}
		}
	}
	if trace(m.t("/etc/kat/" + k + ".json")) {
		fail("存在旧协议配置但没有受管单元；不覆盖，未做任何改动")
	}
}
func (m *manager) legacyOwned(n string) (string, string) {
	m.checkPrivate("/etc/kat")
	m.owned("/etc/kat/" + n + ".json")
	for _, d := range systemDirs {
		if trace(m.t(d + "/kat-" + n + ".service.d")) {
			fail("旧单元有 drop-in；已拒绝操作")
		}
		if d != "/etc/systemd/system" && trace(m.t(d+"/kat-"+n+".service")) {
			fail("旧单元来源冲突；已拒绝操作")
		}
	}
	raw := string(readOwned(m.owned("/etc/systemd/system/kat-" + n + ".service")))
	require(unitBody(raw, "/etc/kat/"+n+".json", false) == binPath)
	marks := marks(raw)
	var k string
	if has(kinds, n) {
		k = n
	} else {
		switch marks["TLS"] {
		case "random-insecure", "legacy-insecure":
			k = "anytls"
		case "supplied", "self-signed":
			k = "trojan"
		default:
			k = "ss"
		}
	}
	validateMarks(marks, k)
	r := m.managedKernel(true)
	require(marks["SHA256"] == r["sha256"])
	m.effective("kat-"+n+".service", true)
	return raw, marks["SHA256"]
}
func (m *manager) legacyLoad(n string) legacyEntry {
	raw, digest := m.legacyOwned(n)
	data := object(loads(secret(m.owned("/etc/kat/" + n + ".json"))))
	a := array(data["inbounds"])
	require(len(a) == 1)
	in := object(a[0])
	k := kindOf(in)
	require(k != "" && (!has(kinds, n) || k == n))
	validateMarks(marks(raw), k)
	info := node(k, in)
	m.check(m.owned(binPath), data, nil)
	mk := marks(raw)
	if k == "anytls" {
		require((mk["TLS"] == "random-insecure") == (info.TLS == nil))
	}
	if k == "trojan" {
		cert := readCertificate(m.t(str(info.TLS["cert"])))
		require(certificateMode(cert) == mk["TLS"])
		if mk["SNI"] != "" {
			require(covers(cert, mk["SNI"]))
		}
		info.Policy = mk["TLS"]
		info.SNI = mk["SNI"]
	}
	return legacyEntry{n, k, raw, digest, data, info}
}
func (m *manager) mergeLegacy(items []legacyEntry) (obj, string) {
	data := obj{"inbounds": []any{}}
	raw := unitText(items[0].Digest)
	for _, item := range items {
		in := object(clone(array(item.Data["inbounds"])[0]))
		in["name"] = item.Name
		data["inbounds"] = append(array(data["inbounds"]), in)
		mk := marks(item.Raw)
		raw = replaceMarks(raw, item.Name, mk["TLS"], mk["SNI"], certSums(item.Raw, item.Name, true), false)
		if s, ok := mk["Adopted"]; ok {
			raw += "# KatManagerAdopted." + item.Name + "=" + s + "\n"
		}
		for k, v := range item.Data {
			if k == "inbounds" {
				continue
			}
			if k == "limits" {
				o := object(v)
				if data[k] == nil {
					data[k] = obj{}
				}
				target := object(data[k])
				for f, s := range o {
					if old, ok := target[f]; ok && !bytes.Equal(encode(old), encode(s)) {
						fail("limits." + f + " 显式值冲突；已拒绝迁移")
					}
					target[f] = clone(s)
				}
			} else if old, ok := data[k]; ok {
				if !bytes.Equal(encode(old), encode(v)) {
					fail("顶层块 " + k + " 不同；已拒绝迁移")
				}
			} else {
				data[k] = clone(v)
			}
		}
	}
	sharedConfig(data)
	sharedUnit(raw)
	m.check(m.owned(binPath), data, nil)
	return data, raw
}
func masked(v any) any {
	switch v := v.(type) {
	case map[string]any:
		o := obj{}
		for k, v := range v {
			l := strings.ToLower(k)
			if k == "key" || strings.Contains(l, "password") || strings.Contains(l, "secret") || strings.Contains(l, "token") {
				o[k] = "***"
			} else {
				o[k] = masked(v)
			}
		}
		return o
	case []any:
		a := []any{}
		for _, v := range v {
			a = append(a, masked(v))
		}
		return a
	}
	return v
}
func (m *manager) migrate() {
	m.noEdit()
	m.noKernel()
	names := m.legacyNames()
	if len(names) == 0 {
		if m.shared() != nil {
			fmt.Fprintln(m.out, "✓ 已经是新布局，无需迁移")
			return
		}
		fail("没有可迁移的 Manager 旧单元")
	}
	if (trace(m.owned(configPath)) && !has(names, "config")) || trace(m.owned(servicePath)) {
		fail("新旧布局同时存在；已拒绝迁移")
	}
	m.managedUnit(has(names, "config"))
	items := []legacyEntry{}
	for _, n := range names {
		items = append(items, m.legacyLoad(n))
	}
	data, raw := m.mergeLegacy(items)
	if !atLeast(str(m.managedKernel(true)["version"]), 0, 8, 4) {
		fail("迁移需要 Kat ≥ 0.8.4；请先更新内核")
	}
	if m.a.DryRun {
		fmt.Fprint(m.out, string(encode(masked(data))))
		for _, n := range names {
			fmt.Fprintln(m.out, "▶ 将停止、禁用并删除 kat-"+n+".service；合并 /etc/kat/"+n+".json")
		}
		return
	}
	m.prepareState()
	privateDir(m.owned(statePath), false)
	backup := m.owned(statePath + "/migrate-backup-" + time.Now().UTC().Format("20060102T150405Z"))
	must(os.Mkdir(backup, 0700))
	saved := []material{}
	states := map[string]unitState{}
	statesJSON := obj{}
	for _, item := range items {
		n := item.Name
		s := m.unitState("kat-" + n + ".service")
		if !m.a.Offline {
			require(has([]string{"enabled", "disabled"}, s.Enabled) && has([]string{"active", "inactive", "failed"}, s.Active))
		}
		states[n] = s
		statesJSON[n] = []any{s.Enabled, s.Active}
		for _, p := range []string{"/etc/systemd/system/kat-" + n + ".service", "/etc/kat/" + n + ".json"} {
			p = m.owned(p)
			var b []byte
			if strings.HasSuffix(p, ".json") {
				b = secret(p)
			} else {
				b = readOwned(p)
			}
			st, e := os.Lstat(p)
			must(e)
			saved = append(saved, material{Path: p, Value: b, Mode: st.Mode().Perm(), Existed: true})
			writeNew(filepath.Join(backup, filepath.Base(p)), b, 0600)
		}
	}
	writeNew(filepath.Join(backup, "states.json"), encode(statesJSON), 0600)
	newConfig, newUnit := false, false
	err := attempt(func() {
		if has(names, "config") {
			atomicWrite(m.owned(configPath), encode(data), 0600)
		} else {
			writeNew(m.owned(configPath), encode(data), 0600)
		}
		newConfig = true
		writeNew(m.owned(servicePath), []byte(raw), 0644)
		newUnit = true
		m.check(m.owned(binPath), data, nil)
		m.fault("migrate-check")
		m.ctl(true, "daemon-reload")
		m.effective("kat.service", true)
		for _, n := range names {
			m.ctl(true, "stop", "kat-"+n+".service")
		}
		m.fault("migrate-start")
		m.ctl(true, "enable", "--now", "kat.service")
		require(m.waitActive("kat.service"))
		m.waitListeners(data)
		for _, n := range names {
			m.ctl(true, "disable", "kat-"+n+".service")
			must(os.Remove(m.owned("/etc/systemd/system/kat-" + n + ".service")))
			if n != "config" {
				must(os.Remove(m.owned("/etc/kat/" + n + ".json")))
			}
			m.fault("migrate-delete")
		}
		m.ctl(true, "daemon-reload")
	})
	if err != nil {
		if newUnit {
			if !m.ctl(false, "disable", "--now", "kat.service") {
				fail("迁移失败且新服务无法停用；保留文件，请人工恢复备份 " + m.shown(backup))
			}
			must(os.Remove(m.owned(servicePath)))
		}
		if newConfig {
			must(os.Remove(m.owned(configPath)))
		}
		back := attempt(func() {
			for _, s := range saved {
				atomicWrite(s.Path, s.Value, s.Mode)
			}
			restored := true
			for _, n := range names {
				if !m.restore("kat-"+n+".service", states[n], false) {
					restored = false
				}
			}
			require(restored)
		})
		if back != nil {
			fail("迁移失败；回滚不完整，请人工检查；备份 " + m.shown(backup))
		}
		fail("迁移失败；已完整回滚旧文件与服务状态；备份 " + m.shown(backup))
	}
	fmt.Fprintln(m.out, "✓ 迁移成功：所有入站由 kat.service / /etc/kat/config.json 提供；备份 "+m.shown(backup))
}
func (m *manager) waitListeners(data obj) {
	if m.a.Offline {
		m.fault("migrate-listeners")
		return
	}
	pid := m.query("show", "kat.service", "--property=MainPID", "--value")
	number(pid, 0)
	deadline := time.Now().Add(10 * time.Second)
	for {
		all := true
		for _, v := range array(data["inbounds"]) {
			in := object(v)
			h, p := address(in["listen"])
			all = all && m.listening(pid, h, p, false)
			if in["protocol"] == "shadowsocks" {
				all = all && m.listening(pid, h, p, true)
			}
		}
		if all {
			return
		}
		if time.Now().After(deadline) {
			fail("迁移后入站监听地址未全部就绪")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
func (m *manager) listening(pid, host string, port int, udp bool) bool {
	fds, e := os.ReadDir(m.t("/proc/" + pid + "/fd"))
	must(e)
	inodes := map[string]bool{}
	for _, fd := range fds {
		t, e := os.Readlink(m.t("/proc/" + pid + "/fd/" + fd.Name()))
		if e == nil && strings.HasPrefix(t, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(t, "socket:["), "]")] = true
		}
	}
	proto := "tcp"
	if udp {
		proto = "udp"
	}
	families := []string{""}
	if strings.Contains(host, ":") {
		families = []string{"6"}
	} else if !udp {
		families = append(families, "6")
	}
	for _, f := range families {
		b, e := os.ReadFile(m.t("/proc/net/" + proto + f))
		if e != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n")[1:] {
			fields := strings.Fields(l)
			if len(fields) < 10 || !inodes[fields[9]] || (!udp && fields[3] != "0A") {
				continue
			}
			ip, p, ok := strings.Cut(fields[1], ":")
			if !ok {
				continue
			}
			n, e := strconv.ParseInt(p, 16, 32)
			if e != nil || int(n) != port {
				continue
			}
			b, e := hex.DecodeString(ip)
			if e != nil || len(b)%4 != 0 {
				continue
			}
			for i := 0; i < len(b); i += 4 {
				b[i], b[i+3] = b[i+3], b[i]
				b[i+1], b[i+2] = b[i+2], b[i+1]
			}
			bound, want := net.IP(b), net.ParseIP(host)
			if bound.Equal(want) {
				return true
			}
			if !udp && !strings.Contains(host, ":") && bound.Equal(net.IPv6zero) {
				h := host
				if want.IsUnspecified() {
					h = "127.0.0.1"
				}
				c, e := net.DialTimeout("tcp", joinAddress(h, port), 500*time.Millisecond)
				if e == nil {
					c.Close()
					return true
				}
			}
		}
	}
	return false
}
