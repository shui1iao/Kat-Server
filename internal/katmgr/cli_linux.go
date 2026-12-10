//go:build linux

package katmgr

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

type options struct {
	Action, Kind, Name, Version, Binary, SHA256, Listen, Method, CredentialFile, Username, Cert, Key, SNI, TLSPolicy, Host, Root string
	Port, Lines                                                                                                                  int
	Ack, Purge, DryRun, Follow, Offline, Yes                                                                                     bool
	Credential                                                                                                                   *string
}

const usage = `kat manage —— 一进程 / 一配置，多协议入站（SS / AnyTLS / Trojan / SOCKS5）
用法：
  kat manage                           交互首页（读 /dev/tty）
  kat manage install|modify|uninstall <协议> [参数]
  kat manage view|config|status [协议] [--name NAME]
  kat manage start|stop|restart [协议]   启停整个 kat.service，影响所有协议
  kat manage logs [协议] [--lines N] [--follow]
  kat manage update [--version X.Y.Z | --binary FILE --sha256 HEX]
  kat manage migrate [--dry-run]
  kat manage capabilities              GUKO 机器接口（单行 JSON）
协议：ss | anytls | trojan | socks5。每种协议可有多个入站。
首次名为协议，重复安装自动命名 <协议>-2、-3……；--name 指定唯一名字。
modify/uninstall/view 同协议多入站时必须 --name，菜单可选择。
所有入站共用 /etc/kat/config.json（0600）和 kat.service。
check → 原子写入 → 同步 reload；失败恢复原文件并再次 reload，不重启。
最后一个入站删除后停止/禁用并移除 unit 和 JSON。证书、内核默认保留。
旧布局只读：请先 kat manage migrate --dry-run，再 migrate（有备份、失败回滚）。
参数：
  --port N | --listen IP:PORT           监听；IPv6 写 [::]:PORT，默认随机空闲端口
  --name NAME                          受管名：字母/数字开头，1-64字节 ASCII 字母数字及 _.-
  --method M                           SS 方法，默认 2022-blake3-aes-128-gcm
  --credential-file F                  私有凭据文件，精确内容，不含换行；默认随机
  --username NAME                      SOCKS5 用户名，默认随机（SOCKS5 明文不加密）
  --cert F --key F [--sni D]            Trojan 自备证书/SNI，默认自签证书
  --tls-policy legacy-insecure --ack-certificate-change  AnyTLS 自备证书确认
  --tls-policy random-insecure --ack-certificate-change  modify AnyTLS 切回随机证书
  --host ADDR                          节点地址，默认查询公网 IPv4
  --sha256 HEX                         首次自安装的当前二进制摘要；update 可带外校验
  --binary FILE --sha256 HEX            本地已校验内核；换内核必须 update
  --version X.Y.Z                      update 默认 latest（新布局需要 ≥ 0.8.4）
  --purge                              卸载时清理有归属证据且未被引用的材料
  --yes                                非交互，不等待任何输入（不代替证书确认参数）
  --offline --root DIR                  可信非 / 隔离目录，不操作实际服务；不是 dry-run
view/config 显式输出节点凭据，仅写 stdout；请保护输出。
`

var actions = []string{"install", "modify", "uninstall", "view", "config", "status", "logs", "start", "stop", "restart", "update", "migrate", "capabilities", "help", "menu"}

func parse(args []string) options {
	a := options{Root: "/"}
	words := []string{}
	values := map[string]*string{"name": &a.Name, "version": &a.Version, "binary": &a.Binary, "sha256": &a.SHA256, "listen": &a.Listen, "method": &a.Method, "credential-file": &a.CredentialFile, "username": &a.Username, "cert": &a.Cert, "key": &a.Key, "sni": &a.SNI, "tls-policy": &a.TLSPolicy, "host": &a.Host, "root": &a.Root}
	bools := map[string]*bool{"ack-certificate-change": &a.Ack, "purge": &a.Purge, "dry-run": &a.DryRun, "follow": &a.Follow, "offline": &a.Offline, "yes": &a.Yes}
	seen := map[string]bool{}
	help := false
	for i := 0; i < len(args); i++ {
		s := args[i]
		if s == "-h" || s == "--help" {
			help = true
			continue
		}
		if !strings.HasPrefix(s, "-") {
			words = append(words, strings.ToLower(s))
			continue
		}
		require(strings.HasPrefix(s, "--"))
		k, v, eq := strings.Cut(s[2:], "=")
		if seen[k] {
			fail("参数重复；请检查命令（kat manage help）")
		}
		seen[k] = true
		if p, ok := bools[k]; ok {
			require(!eq)
			*p = true
			continue
		}
		if _, ok := values[k]; !ok && k != "port" && k != "lines" {
			fail("未知参数（见 kat manage help）")
		}
		if !eq {
			i++
			if i >= len(args) {
				fail("参数缺少值（见 kat manage help）")
			}
			v = args[i]
		}
		require(v != "")
		if p, ok := values[k]; ok {
			*p = v
		} else if k == "port" {
			a.Port = number(v, 65535)
		} else {
			a.Lines = number(v, 0)
		}
	}
	if help || (len(words) > 0 && words[0] == "help") {
		a.Action = "help"
		return a
	}
	if len(words) == 0 {
		a.Action = "menu"
		return a
	}
	aliases := map[string]string{"ss": "ss", "shadowsocks": "ss", "anytls": "anytls", "trojan": "trojan", "socks": "socks5", "socks5": "socks5"}
	if len(words) == 2 && aliases[words[0]] != "" && has(actions, words[1]) {
		words[0], words[1] = words[1], words[0]
	}
	require(len(words) <= 2)
	a.Action = words[0]
	if !has(actions, a.Action) {
		fail("未知动作（见 kat manage help）")
	}
	if len(words) == 2 {
		a.Kind = aliases[words[1]]
		require(a.Kind != "")
	}
	if has([]string{"update", "migrate", "menu", "capabilities"}, a.Action) && a.Kind != "" {
		fail("该动作作用于共享内核和所有 Kat 服务，不带协议")
	}
	if has([]string{"install", "modify", "uninstall"}, a.Action) && a.Kind == "" {
		fail("该动作需要指定协议：ss / anytls / trojan / socks5")
	}
	if a.Name != "" {
		name(a.Name)
		if a.Action == "install" {
			managedName(a.Name)
		}
		if !has([]string{"install", "modify", "uninstall", "view", "config"}, a.Action) {
			fail("--name 仅用于 install/modify/uninstall/view/config")
		}
	}
	if a.Action != "logs" && (a.Lines != 0 || a.Follow) {
		fail("--lines/--follow 仅用于 logs")
	}
	if a.DryRun && a.Action != "migrate" {
		fail("--dry-run 仅用于 migrate")
	}
	if a.Purge && a.Action != "uninstall" {
		fail("--purge 仅用于 uninstall")
	}
	if a.TLSPolicy != "" && !has([]string{"random-insecure", "legacy-insecure"}, a.TLSPolicy) {
		fail("--tls-policy 无效")
	}
	if a.SHA256 != "" && !hexRE.MatchString(a.SHA256) {
		fail("--sha256 必须是 64 位小写十六进制")
	}
	if a.Version != "" && !versionRE.MatchString(a.Version) {
		fail("版本号格式应为 X.Y.Z")
	}
	return a
}
func capabilities(version string) obj {
	return obj{"manage_api": 1, "version": version, "layout": "kat.service+config.json", "kinds": kinds, "actions": actions, "install_flags": []string{"--port", "--listen", "--method", "--credential-file", "--username", "--cert", "--key", "--sni", "--tls-policy", "--ack-certificate-change", "--host", "--name", "--sha256", "--yes"}}
}

// Run is the only public boundary. Diagnostics never include kernel/JSON/OS
// error payloads or operator-supplied flag values (which may be credentials).
func Run(args []string, version string, out, err io.Writer) (result error) {
	defer func() {
		if r := recover(); r != nil {
			if f, ok := r.(failure); ok {
				result = f
			} else {
				result = failure(rejected)
			}
		}
	}()
	a := parse(args)
	if a.Action == "help" {
		fmt.Fprintln(out, "Kat "+version)
		fmt.Fprint(out, usage)
		return nil
	}
	if a.Action == "capabilities" {
		fmt.Fprintln(out, compact(capabilities(version)))
		return nil
	}
	if os.Geteuid() != 0 {
		fail("请用 root 运行")
	}
	m := newManager(a, version, out, err)
	defer m.close()
	m.run()
	return nil
}
func (m *manager) run() {
	a := m.a
	if a.Action == "menu" {
		m.menu()
		return
	}
	if has([]string{"install", "modify", "uninstall", "start", "stop", "restart", "update", "migrate"}, a.Action) && !(a.Action == "migrate" && a.DryRun) {
		m.lock()
	}
	if has([]string{"install", "modify", "uninstall", "start", "stop", "restart", "update"}, a.Action) && len(m.legacyNames()) > 0 {
		fail("检测到旧布局，请先运行 kat manage migrate（可先加 --dry-run）")
	}
	switch a.Action {
	case "install":
		m.install()
	case "modify":
		m.modify()
	case "uninstall":
		m.uninstall()
	case "update":
		m.update()
	case "migrate":
		m.migrate()
	case "view", "config":
		m.view()
	case "status":
		m.noEdit()
		m.noKernel()
		m.overview()
		if len(m.legacyNames()) == 0 {
			if raw, _ := m.managedUnit(false); raw != "" {
				m.ctl(false, "--no-pager", "--full", "status", "kat.service")
			}
		}
	case "logs":
		m.logs()
	case "start", "stop", "restart":
		m.serviceAction()
	}
}
func terminal(f *os.File) bool {
	_, e := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return e == nil
}
func (m *manager) interactive() bool {
	if m.a.Yes {
		return false
	}
	f, e := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_NOCTTY, 0)
	if e != nil {
		return false
	}
	f.Close()
	return true
}
func (m *manager) ask(q string, secret bool) string {
	if !m.interactive() {
		fail("非交互调用不能等待输入；请通过参数明确指定")
	}
	f, e := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_NOCTTY, 0)
	if e != nil {
		fail("没有可安全输入的终端；请使用命令行参数")
	}
	defer f.Close()
	if secret {
		state, e := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
		must(e)
		hidden := *state
		hidden.Lflag &^= unix.ECHO
		must(unix.IoctlSetTermios(int(f.Fd()), unix.TCSETS, &hidden))
		defer unix.IoctlSetTermios(int(f.Fd()), unix.TCSETS, state)
		defer fmt.Fprintln(f)
	}
	fmt.Fprint(f, q)
	b := []byte{}
	buf := make([]byte, 1)
	for len(b) < 4097 {
		n, e := f.Read(buf)
		if e != nil || n == 0 {
			fail("终端输入已结束")
		}
		if buf[0] == '\n' {
			if secret {
				return strings.TrimSuffix(string(b), "\r")
			}
			return strings.TrimSpace(string(b))
		}
		b = append(b, buf[0])
	}
	fail("输入过长")
	return ""
}
