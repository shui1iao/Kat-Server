//go:build linux

package katmgr

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/shui1iao/Kat/internal/kernel"
)

type manager struct {
	a             options
	version       string
	out, err      io.Writer
	cleanup       []func()
	stub, journal string
	settle        time.Duration
	self          string
}
type installation struct {
	Data        obj
	Raw, Digest string
}
type entry struct {
	In         obj
	Info       nodeInfo
	Kind, Name string
}
type unitState struct{ Enabled, Active string }

func newManager(a options, version string, out, err io.Writer) *manager {
	root, e := filepath.Abs(a.Root)
	must(e)
	require(!dotdot(a.Root))
	resolved, e := filepath.EvalSymlinks(root)
	must(e)
	if resolved != root || (root != "/") != a.Offline {
		fail("--offline 必须搭配明确的非 / 隔离目录 --root；不接受链接或路径回退")
	}
	parents(root, true)
	trustedDir(root, false)
	a.Root = root
	m := &manager{a: a, version: version, out: out, err: err, settle: 3 * time.Second}
	if a.Host != "" {
		m.a.Host = outputHost(a.Host)
	}
	if a.Offline {
		m.stub = os.Getenv("KAT_MANAGER_TEST_SYSTEMCTL")
		m.journal = os.Getenv("KAT_MANAGER_TEST_JOURNALCTL")
	}
	if v := os.Getenv("KAT_MANAGER_SETTLE_SECONDS"); v != "" {
		n, e := strconv.ParseFloat(v, 64)
		must(e)
		require(n >= 0 && n <= 60)
		m.settle = time.Duration(n * float64(time.Second))
	}
	m.self, e = os.Executable()
	must(e)
	m.sourceSHA()
	return m
}
func (m *manager) close() {
	for i := len(m.cleanup) - 1; i >= 0; i-- {
		m.cleanup[i]()
	}
}

// sourceSHA authenticates a wrapper's temporary executable without turning
// read-only actions into kernel-edit actions. Only self-install consumes this
// pin; an explicit install/update candidate has a separate identity.
func (m *manager) sourceSHA() {
	digest := os.Getenv("KAT_MANAGE_SOURCE_SHA256")
	if digest == "" {
		return
	}
	if !hexRE.MatchString(digest) || fileHash(m.self) != digest {
		fail("当前可执行文件与来源 SHA256 不符；已拒绝操作")
	}
	if m.a.Action == "install" && m.a.Binary == "" {
		if m.a.SHA256 != "" && m.a.SHA256 != digest {
			fail("--sha256 与来源摘要不一致；已拒绝操作")
		}
		m.a.SHA256 = digest
	}
}

// runCommand always cancels its timeout, including fast successful commands.
func runCommand(timeout time.Duration, program string, args []string, out, err io.Writer) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, program, args...)
	if out != nil {
		c.Stdout = out
		c.Stderr = err
		return nil, c.Run()
	}
	return c.Output()
}
func (m *manager) ctl(check bool, args ...string) bool {
	prog := "systemctl"
	if m.a.Offline {
		fmt.Fprintln(m.out, "OFFLINE systemctl "+strings.Join(args, " "))
		if m.stub == "" {
			return true
		}
		prog = m.stub
	}
	_, e := runCommand(90*time.Second, prog, args, m.out, m.err)
	if e != nil && check {
		fail("systemctl " + strings.Join(args, " ") + " 执行失败")
	}
	return e == nil
}
func (m *manager) query(args ...string) string {
	value, _ := m.queryResult(args...)
	return value
}
func (m *manager) queryResult(args ...string) (string, error) {
	prog := "systemctl"
	if m.a.Offline {
		if m.stub == "" {
			return "", nil
		}
		prog = m.stub
	}
	b, e := runCommand(30*time.Second, prog, args, nil, nil)
	return strings.TrimSpace(string(b)), e
}
func (m *manager) effective(n string, expected bool) {
	if m.a.Offline {
		return
	}
	b, e := runCommand(30*time.Second, "systemctl", []string{"show", "--all", "--property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload", n}, nil, nil)
	props := map[string]string{}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for _, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if ok {
			props[k] = v
		}
	}
	if len(lines) == 4 && len(props) == 4 && props["DropInPaths"] == "" {
		if expected && e == nil && props["LoadState"] == "loaded" && props["FragmentPath"] == "/etc/systemd/system/"+n && props["NeedDaemonReload"] == "no" {
			return
		}
		if !expected && (e == nil || exitCode(e) == 4) && props["LoadState"] == "not-found" && props["FragmentPath"] == "" {
			return
		}
	}
	fail(n + " 生效单元来源、drop-in 或加载状态无法确认；已拒绝操作")
}
func exitCode(e error) int {
	if e, ok := e.(*exec.ExitError); ok {
		return e.ExitCode()
	}
	return -1
}
func (m *manager) waitActive(n string) bool {
	if m.a.Offline && m.stub == "" {
		return true
	}
	time.Sleep(m.settle)
	deadline := time.Now().Add(10 * time.Second)
	for {
		s := m.query("is-active", n)
		if s == "active" {
			// Restart=on-failure can briefly report active between failed attempts.
			// Do not commit an update on that transient state.
			pid := m.query("show", n, "--property=MainPID", "--value")
			if !m.a.Offline {
				time.Sleep(time.Second)
			}
			return m.query("is-active", n) == "active" && (m.a.Offline || (pid != "0" && pid != "" && m.query("show", n, "--property=MainPID", "--value") == pid))
		}
		if s != "activating" || time.Now().After(deadline) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}
func (m *manager) unitState(n string) unitState {
	return unitState{m.query("is-enabled", n), m.query("is-active", n)}
}
func (m *manager) restore(n string, s unitState, restart bool) bool {
	// Continue best-effort recovery even if an earlier step fails, but never
	// report success from only the running state or a command's exit status.
	problems := []string{}
	step := func(args ...string) {
		if !m.ctl(false, args...) {
			problems = append(problems, args[0])
		}
	}
	step("daemon-reload")
	if s.Enabled == "enabled" || s.Enabled == "" {
		step("enable", n)
	} else if s.Enabled == "disabled" {
		step("disable", n)
	}
	if s.Active == "active" || s.Active == "" {
		if restart || m.query("is-active", n) != "active" {
			step("restart", n)
		}
		if !m.waitActive(n) {
			problems = append(problems, "等待 active")
		}
	} else {
		step("stop", n)
	}
	enabled, enabledErr := m.queryResult("is-enabled", n)
	active, activeErr := m.queryResult("is-active", n)
	actual := unitState{enabled, active}
	// systemctl uses nonzero status for valid disabled/inactive/failed states.
	if enabledErr != nil && !(enabled == "disabled" && exitCode(enabledErr) == 1) || activeErr != nil && !((active == "inactive" || active == "failed") && exitCode(activeErr) == 3) {
		problems = append(problems, "回读最终状态失败")
	}
	// Empty snapshots exist only in offline mode without a systemctl stub.
	simulated := m.a.Offline && m.stub == "" && s == (unitState{}) && actual == (unitState{})
	if !simulated && (s.Enabled == "" || s.Active == "" || actual != s) {
		problems = append(problems, "最终状态与原状态不一致或无法确认")
	}
	if len(problems) > 0 {
		state := func(s string) string {
			if has([]string{"enabled", "disabled", "active", "inactive", "failed", "activating", "deactivating", "static", "masked", "not-found"}, s) {
				return s
			}
			return "未知"
		}
		fmt.Fprintf(m.err, "回滚不完整：%s；期望 enabled=%s active=%s，实际 enabled=%s active=%s；失败步骤：%s\n", n, state(s.Enabled), state(s.Active), state(actual.Enabled), state(actual.Active), strings.Join(problems, "、"))
		return false
	}
	return true
}
func (m *manager) managedUnit(legacyConfig bool) (string, string) {
	paths := []string{}
	for _, d := range systemDirs {
		for _, s := range []string{".service", ".service.d"} {
			p := d + "/kat" + s
			if trace(m.t(p)) {
				paths = append(paths, p)
			}
		}
	}
	if len(paths) == 0 && (legacyConfig || !trace(m.owned(configPath))) {
		m.effective("kat.service", false)
		return "", ""
	}
	if len(paths) != 1 || paths[0] != servicePath {
		fail("kat.service 来源冲突或存在 drop-in；已拒绝操作")
	}
	m.checkPrivate("/etc/kat")
	m.owned(configPath)
	raw := string(readOwned(m.owned(servicePath)))
	digest := sharedUnit(raw)
	r := m.managedKernel(true)
	require(str(r["sha256"]) == digest)
	m.effective("kat.service", true)
	return raw, digest
}
func (m *manager) shared() *installation {
	raw, d := m.managedUnit(false)
	if raw == "" {
		return nil
	}
	data := sharedConfig(loads(secret(m.owned(configPath))))
	m.check(m.owned(binPath), data, nil)
	names := map[string]bool{}
	for _, v := range array(data["inbounds"]) {
		in := object(v)
		n := name(in["name"])
		names[n] = true
	}
	for k := range marks(raw) {
		if _, n, ok := strings.Cut(k, "."); ok {
			require(names[n])
		}
	}
	return &installation{data, raw, d}
}
func (m *manager) entry(item *installation, in obj) entry {
	k, n := kindOf(in), name(in["name"])
	info := node(k, in)
	err := attempt(func() {
		marks := scopedMarks(item.Raw, n)
		validateMarks(marks, k)
		if k == "anytls" {
			require((marks["TLS"] == "random-insecure") == (info.TLS == nil))
		}
		if k == "trojan" {
			cert := m.t(str(info.TLS["cert"]))
			require(certificateMode(readCertificate(cert)) == marks["TLS"])
			if marks["SNI"] != "" {
				require(covers(readCertificate(cert), marks["SNI"]))
			}
			info.Policy = marks["TLS"]
			info.SNI = marks["SNI"]
		}
		if (k == "trojan" || k == "anytls") && info.TLS != nil {
			shape(info.TLS, []string{"cert", "key"}, nil)
		}
	})
	if err != nil {
		info.Manual = true
	}
	return entry{in, info, k, n}
}
func (m *manager) selectEntry(item *installation) entry {
	require(item != nil)
	candidates := []obj{}
	for _, v := range array(item.Data["inbounds"]) {
		in := object(v)
		if kindOf(in) != m.a.Kind {
			continue
		}
		if m.a.Name != "" && in["name"] != m.a.Name {
			continue
		}
		candidates = append(candidates, in)
	}
	if len(candidates) == 0 {
		fail("未安装所选协议/入站")
	}
	if len(candidates) > 1 {
		names := []string{}
		for _, e := range candidates {
			names = append(names, str(e["name"]))
		}
		fail("同一协议有多个入站，请用 --name 选择：" + strings.Join(names, "、"))
	}
	if !managedNameRE.MatchString(str(candidates[0]["name"])) {
		fail("名称不受管理支持，只读；未做任何改动")
	}
	var selected entry
	err := attempt(func() { selected = m.entry(item, candidates[0]); require(!selected.Info.Manual) })
	if err != nil {
		fail("该入站形状或 TLS 标记不受支持，只读；未做任何改动")
	}
	return selected
}

// check rebases a private copy only. Every key path (link and target) must
// have trusted parents; modern Certbot symlinks are supported, not relaxed.
func (m *manager) check(binary string, data obj, external map[string]bool) {
	copy := object(clone(data))
	rebase := func(v any) string {
		s := text(v)
		require(!dotdot(s))
		p := m.t(s)
		q, e := filepath.EvalSymlinks(p)
		if e == nil {
			r, e := filepath.Rel(m.a.Root, q)
			must(e)
			require(r != ".." && !strings.HasPrefix(r, "../"))
		}
		return p
	}
	fields := func(o obj, keys ...string) {
		for _, k := range keys {
			if v, ok := o[k]; ok && v != "" && v != nil {
				o[k] = rebase(v)
			}
		}
	}
	for _, v := range array(copy["inbounds"]) {
		in := object(v)
		if v, ok := in["tls"]; ok {
			tls := object(v)
			pairs := []any{}
			if _, ok := tls["cert"]; ok {
				pairs = append(pairs, tls)
			} else if _, ok := tls["key"]; ok {
				pairs = append(pairs, tls)
			}
			if v, ok := tls["certificates"]; ok {
				pairs = append(pairs, array(v)...)
			}
			for _, v := range pairs {
				pair := object(v)
				for _, k := range []string{"cert", "key"} {
					s := text(pair[k])
					if !external[s] {
						pair[k] = rebase(s)
					}
				}
				key := text(pair["key"])
				parents(key, true)
				trustedDir(filepath.Dir(key), false)
				resolved, e := filepath.EvalSymlinks(key)
				must(e)
				parents(resolved, true)
				trustedDir(filepath.Dir(resolved), false)
				st, e := os.Stat(resolved)
				must(e)
				checked(st, true)
			}
			if v, ok := tls["acme"]; ok {
				acme := object(v)
				fields(acme, "storage", "webroot", "directory_ca")
				if v, ok := acme["dns"]; ok {
					fields(object(v), "api_token_file")
				}
			}
		}
	}
	for b, keys := range map[string][]string{"log": {"file"}, "stats": {"file"}, "api": {"socket"}} {
		if v, ok := copy[b]; ok {
			fields(object(v), keys...)
		}
	}
	folder := m.owned("/etc/kat")
	if !trace(folder) {
		folder = m.scratch()
	} else {
		m.checkPrivate("/etc/kat")
	}
	f, e := os.CreateTemp(folder, ".kat-check-")
	must(e)
	defer os.Remove(f.Name())
	defer f.Close()
	_, e = f.Write(encode(copy))
	must(e)
	must(f.Close())
	// The running kernel is the authoritative validator. A candidate with a
	// different digest must additionally pass its own check before update.
	_, e = kernel.Load(f.Name())
	if e != nil {
		fail("新配置未通过 kat check；未做任何改动")
	}
	if binary != "" && fileHash(binary) != fileHash(m.self) {
		_, e = runCommand(15*time.Second, binary, []string{"check", f.Name()}, io.Discard, io.Discard)
		if e != nil {
			fail("候选内核 kat check 未通过；未做任何改动")
		}
	}
}
func (m *manager) reload() {
	if m.a.Offline {
		fmt.Fprintln(m.out, "OFFLINE kat reload -c /etc/kat/config.json")
		if m.stub == "" {
			return
		}
	}
	_, e := runCommand(30*time.Second, m.owned(binPath), []string{"reload", "-c", m.owned(configPath)}, io.Discard, io.Discard)
	if e != nil {
		fail("kat reload 失败")
	}
}

type material struct {
	Path    string
	Value   []byte
	Mode    os.FileMode
	Existed bool
}

func (m *manager) apply(data obj, raw, point string, materials []material, checked obj, external map[string]bool) {
	sharedConfig(data)
	sharedUnit(raw)
	if checked == nil {
		checked = data
	}
	m.check(m.owned(binPath), checked, external)
	old := secret(m.owned(configPath))
	oldUnit := readOwned(m.owned(servicePath))
	saved := []material{}
	created := []string{}
	for _, v := range materials {
		p := v.Path
		v.Existed = trace(p)
		if v.Existed {
			s, e := os.Lstat(p)
			must(e)
			v.Mode = s.Mode().Perm()
			if v.Mode == 0600 {
				v.Value = secret(p)
			} else {
				v.Value = regular(p)
			}
		}
		saved = append(saved, v)
	}
	e := attempt(func() {
		for _, v := range materials {
			m.makeDir(m.shown(filepath.Dir(v.Path)), 0700, &created)
			atomicWrite(v.Path, v.Value, v.Mode)
		}
		m.fault(point + "-write-config")
		atomicWrite(m.owned(configPath), encode(data), 0600)
		if !bytes.Equal([]byte(raw), oldUnit) {
			atomicWrite(m.owned(servicePath), []byte(raw), 0644)
			m.ctl(true, "daemon-reload")
		}
		m.fault(point + "-after-write")
		m.reload()
	})
	if e != nil {
		back := attempt(func() {
			for _, v := range saved {
				if v.Existed {
					atomicWrite(v.Path, v.Value, v.Mode)
				} else {
					if e := os.Remove(v.Path); e != nil && !os.IsNotExist(e) {
						must(e)
					}
				}
			}
			require(m.undo(created))
			atomicWrite(m.owned(configPath), old, 0600)
			if !bytes.Equal(readOwned(m.owned(servicePath)), oldUnit) {
				atomicWrite(m.owned(servicePath), oldUnit, 0644)
				m.ctl(true, "daemon-reload")
			}
			m.reload()
		})
		if back == nil {
			fail("配置修改失败；已恢复原文件并重新 reload")
		}
		fail("配置修改失败；回退未完全成功，请检查 kat.service 和 /etc/kat/config.json")
	}
}
func (m *manager) busyPorts(udp bool, exclude string) map[int]string {
	p := map[int]string{}
	if trace(m.owned(configPath)) {
		d := sharedConfig(loads(secret(m.owned(configPath))))
		for _, v := range array(d["inbounds"]) {
			in := object(v)
			if in["name"] != exclude {
				_, n := address(in["listen"])
				p[n] = "Kat 入站 " + str(in["name"])
			}
		}
	}
	names := []string{"tcp", "tcp6"}
	if udp {
		names = append(names, "udp", "udp6")
	}
	for _, n := range names {
		b, e := os.ReadFile(m.t("/proc/net/" + n))
		if e != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(l)
			if len(f) > 3 && (strings.HasPrefix(n, "udp") || f[3] == "0A") {
				_, s, ok := strings.Cut(f[1], ":")
				if !ok {
					continue
				}
				i, e := strconv.ParseInt(s, 16, 32)
				if e == nil && p[int(i)] == "" {
					p[int(i)] = "已有进程监听 " + n
				}
			}
		}
	}
	return p
}
func (m *manager) freePort(p int, k, exclude string) {
	if o := m.busyPorts(k == "ss", exclude)[p]; o != "" {
		fail(fmt.Sprintf("端口 %d 已被占用（%s）；请换一个端口，未做任何改动", p, o))
	}
}
func (m *manager) randomPort() int {
	p := m.busyPorts(true, "")
	free := []int{}
	for i := 10000; i <= 65535; i++ {
		if p[i] == "" {
			free = append(free, i)
		}
	}
	if len(free) == 0 {
		fail("10000-65535 之间找不到空闲端口；请用 --port 指定")
	}
	return free[randomInt(len(free))]
}
func joinAddress(h string, p int) string { return net.JoinHostPort(h, strconv.Itoa(p)) }
