//go:build linux

package katmgr

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func isTerminalFD(fd uintptr) bool {
	_, e := unix.IoctlGetTermios(int(fd), unix.TCGETS)
	return e == nil
}
func (m *manager) menuExecute(a options) bool {
	child := newManager(a, m.version, m.out, m.err)
	defer child.close()
	e := attempt(child.run)
	if e != nil {
		fmt.Fprintln(m.err, "✖ "+e.Error())
		return false
	}
	return true
}
func (m *manager) menuBase(action, k, n string) options {
	a := options{Root: m.a.Root, Offline: m.a.Offline, Host: m.a.Host, Action: action, Kind: k, Name: n}
	return a
}
func (m *manager) pick(title string, labels []string) int {
	fmt.Fprintln(m.out, "=== "+title+" ===")
	for i, s := range labels {
		fmt.Fprintf(m.out, "%d. %s\n", i+1, s)
	}
	fmt.Fprintln(m.out, "0. 返回")
	s := m.ask("请选择: ", false)
	if s == "" || s == "0" {
		return -1
	}
	i, e := strconv.Atoi(s)
	if e != nil || i < 1 || i > len(labels) {
		fmt.Fprintln(m.err, "✖ 无效选项")
		return -1
	}
	return i - 1
}
func (m *manager) menuPort(q string) int {
	for {
		s := m.ask(q, false)
		if s == "" {
			return 0
		}
		p := 0
		if attempt(func() { p = number(s, 65535) }) == nil {
			return p
		}
		fmt.Fprintln(m.err, "✖ 端口应为 1-65535")
	}
}
func (m *manager) menuInstall() {
	i := m.pick("安装协议", kinds)
	if i < 0 {
		return
	}
	k := kinds[i]
	a := m.menuBase("install", k, "")
	a.Port = m.menuPort("端口（回车随机 10000-65535）: ")
	if k == "ss" {
		i := m.pick("加密方式（0 使用默认）", methods)
		a.Method = methods[0]
		if i >= 0 {
			a.Method = methods[i]
		}
	}
	if k == "socks5" {
		fmt.Fprintln(m.out, warning)
		a.Username = m.ask("用户名（回车随机）: ", false)
	}
	s := m.ask("密码/密钥（回车随机生成）: ", true)
	if s != "" {
		a.Credential = &s
	}
	if k == "trojan" {
		a.Cert = m.ask("自备证书路径（回车使用自签证书）: ", false)
		if a.Cert != "" {
			a.Key = m.ask("私钥路径: ", false)
			a.SNI = m.ask("客户端 SNI 域名（回车取证书中的域名）: ", false)
		}
	}
	if m.managedKernel(false) == nil {
		a.SHA256 = fileHash(m.self)
		fmt.Fprintln(m.out, "▶ 当前二进制 SHA256："+a.SHA256)
		if !strings.EqualFold(m.ask("确认使用此二进制安装？[y/N]: ", false), "y") {
			return
		}
	}
	m.menuExecute(a)
}
func (m *manager) menuLegacy(names []string) {
	fmt.Fprintln(m.out, "⚠ 旧布局只读；修改前请先迁移")
	i := m.pick("选择旧入站", names)
	if i < 0 {
		return
	}
	item := m.legacyLoad(names[i])
	for {
		i := m.pick("旧入站 "+item.Name+"（只读）", []string{"查看配置", "查看状态", "查看日志"})
		if i < 0 {
			return
		}
		action := []string{"view", "status", "logs"}[i]
		a := m.menuBase(action, "", "")
		if action == "view" {
			a.Kind = item.Kind
			a.Name = item.Name
		}
		if action == "logs" {
			a.Kind = item.Name
		}
		m.menuExecute(a)
		m.ask("按回车继续...", false)
	}
}
func (m *manager) menuManage() {
	if names := m.legacyNames(); len(names) > 0 {
		m.menuLegacy(names)
		return
	}
	item := m.shared()
	if item == nil {
		fmt.Fprintln(m.err, "✖ 未安装 kat.service；旧布局请先迁移")
		return
	}
	entries := []entry{}
	labels := []string{}
	for _, v := range array(item.Data["inbounds"]) {
		in := object(v)
		e := entry{Name: str(in["name"]), Kind: kindOf(in)}
		supported := attempt(func() { e = m.entry(item, in); require(!e.Info.Manual) }) == nil
		if !managedNameRE.MatchString(e.Name) {
			labels = append(labels, e.Name+"（名称不受管理支持，只读）")
		} else if !supported {
			labels = append(labels, e.Name+"（只读）")
		} else {
			labels = append(labels, e.Name+"（"+e.Kind+"）")
		}
		entries = append(entries, e)
	}
	i := m.pick("选择入站", labels)
	if i < 0 {
		return
	}
	e := entries[i]
	for {
		i := m.pick("管理 "+e.Name, []string{"查看配置", "修改配置", "启动全部协议", "停止全部协议", "重启全部协议", "查看状态", "卸载", "查看日志"})
		if i < 0 {
			return
		}
		action := []string{"view", "modify", "start", "stop", "restart", "status", "uninstall", "logs"}[i]
		a := m.menuBase(action, e.Kind, "")
		if has([]string{"view", "modify", "uninstall"}, action) {
			a.Name = e.Name
		}
		switch action {
		case "modify":
			a.Port = m.menuPort("新端口（回车不变）: ")
			if e.Kind == "socks5" {
				a.Username = m.ask("新用户名（回车不变）: ", false)
			}
			s := m.ask("新密码/密钥（回车不变，r 随机生成）: ", true)
			if strings.EqualFold(s, "r") {
				s = randomCredential(e.Kind, e.Info.Method)
			}
			if s != "" {
				a.Credential = &s
			}
			if a.Port == 0 && a.Username == "" && a.Credential == nil {
				fmt.Fprintln(m.out, "▶ 未做修改")
				continue
			}
		case "uninstall":
			if !strings.EqualFold(m.ask("确认卸载该入站（最后一个才停止 kat.service）？[y/N]: ", false), "y") {
				continue
			}
		case "logs":
			s := m.ask("日志：回车最近100行，f实时跟随，0取消: ", false)
			if s == "0" {
				continue
			}
			a.Follow = strings.EqualFold(s, "f")
		}
		m.menuExecute(a)
		m.ask("按回车继续...", false)
		if action == "uninstall" {
			return
		}
	}
}
func (m *manager) menu() {
	if !m.interactive() {
		fail("未检测到交互终端；非交互使用请带参数，见 kat manage help")
	}
	for {
		if terminal(os.Stdout) {
			fmt.Fprint(m.out, "\033[H\033[2J")
		}
		if e := attempt(m.overview); e != nil {
			fmt.Fprintln(m.err, "✖ "+e.Error())
		}
		fmt.Fprintln(m.out, "\n1. 安装协议\n2. 管理协议（查看 / 修改 / 启停 / 卸载）\n3. 更新内核（整个 kat.service）\n4. 迁移旧布局（先预览）\n0. 退出")
		s := m.ask("请输入选项 [0-4]: ", false)
		if s == "0" {
			return
		}
		e := attempt(func() {
			switch s {
			case "1":
				m.menuInstall()
			case "2":
				m.menuManage()
			case "3":
				a := m.menuBase("update", "", "")
				a.Version = m.ask("目标版本（回车 latest）: ", false)
				m.menuExecute(a)
			case "4":
				a := m.menuBase("migrate", "", "")
				a.DryRun = true
				if m.menuExecute(a) && strings.EqualFold(m.ask("确认迁移？[y/N]: ", false), "y") {
					a.DryRun = false
					m.menuExecute(a)
				}
			default:
				fmt.Fprintln(m.err, "✖ 无效选项")
			}
		})
		if e != nil {
			fmt.Fprintln(m.err, "✖ "+e.Error())
		}
		m.ask("按回车继续...", false)
	}
}
