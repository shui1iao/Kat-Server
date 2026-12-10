//go:build linux

package katmgr

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const releaseBase = "https://github.com/shui1iao/Kat-Server/releases/download"
const releaseLatest = "https://api.github.com/repos/shui1iao/Kat-Server/releases/latest"

func (m *manager) kernelRecord() obj {
	p := m.owned(recordPath)
	if !trace(p) {
		return nil
	}
	r := object(loads(readOwned(p)))
	if !versionRE.MatchString(fmt.Sprint(r["version"])) || !hexRE.MatchString(fmt.Sprint(r["sha256"])) {
		fail("内核记录损坏；已拒绝操作")
	}
	return r
}
func (m *manager) managedKernel(required bool) obj {
	r := m.kernelRecord()
	p := m.owned(binPath)
	if !trace(p) {
		if r != nil {
			fail("内核记录存在但 /usr/local/bin/kat 缺失；请人工检查")
		}
		if required {
			fail("本机没有受管 Kat 内核；请先安装一个协议")
		}
		return nil
	}
	executable(p)
	if r == nil {
		fail("/usr/local/bin/kat 已存在，但没有内核记录；不覆盖也不复用，未做任何改动")
	}
	if fileHash(p) != str(r["sha256"]) {
		fail("/usr/local/bin/kat 的 SHA256 与内核记录不符；请人工检查")
	}
	return r
}
func (m *manager) writeRecord(r obj) {
	privateDir(m.owned(statePath), false)
	atomicWrite(m.owned(recordPath), encode(r), 0600)
}
func reportedVersion(p string) string {
	b, e := runCommand(15*time.Second, p, []string{"version"}, nil, nil)
	if e != nil {
		return ""
	}
	re := regexp.MustCompile(`^kat ([0-9]+\.[0-9]+\.[0-9]+)\s*$`)
	s := re.FindStringSubmatch(string(b))
	if s == nil {
		return ""
	}
	return s[1]
}
func (m *manager) arch() {
	arch := runtime.GOARCH
	if m.a.Offline && os.Getenv("KAT_MANAGER_TEST_ARCH") != "" {
		arch = os.Getenv("KAT_MANAGER_TEST_ARCH")
	}
	if arch != "amd64" && arch != "x86_64" {
		fail("Kat 发布件只支持 linux-amd64；未做任何改动")
	}
}
func httpGet(url string, limit int64, timeout time.Duration) []byte {
	client := &http.Client{Timeout: timeout}
	req, e := http.NewRequest("GET", url, nil)
	must(e)
	req.Header.Set("User-Agent", "kat-manager")
	req.Header.Set("Accept", "*/*")
	r, e := client.Do(req)
	if e != nil {
		fail("网络请求失败；未做任何改动")
	}
	defer r.Body.Close()
	require(r.StatusCode == 200)
	b, e := io.ReadAll(io.LimitReader(r.Body, limit+1))
	must(e)
	require(int64(len(b)) <= limit)
	return b
}
func envOr(n, fallback string) string {
	if s := os.Getenv(n); s != "" {
		return s
	}
	return fallback
}
func (m *manager) latest() string {
	d := object(loads(httpGet(envOr("KAT_RELEASE_LATEST_URL", releaseLatest), maxBytes, 30*time.Second)))
	s := str(d["tag_name"])
	require(strings.HasPrefix(s, "v") && versionRE.MatchString(s[1:]))
	return s[1:]
}

type candidate struct{ Path, Version, Digest, Source string }

func (m *manager) local(binary, digest, version string) candidate {
	m.arch()
	if !hexRE.MatchString(digest) {
		fail("本地二进制需要 --sha256（64 位小写十六进制）")
	}
	executable(binary)
	b := readFile(binary, false, false, 256<<20)
	if hash(b) != digest {
		fail("二进制副本的 SHA256 与 --sha256 不符；未执行")
	}
	p := filepath.Join(m.scratch(), "kat")
	writeNew(p, b, 0700)
	v := reportedVersion(p)
	if v == "" || (version != "" && v != version) {
		fail("二进制版本未知或与 --version 不符；未做任何改动")
	}
	return candidate{p, v, digest, "local"}
}
func (m *manager) candidate() candidate {
	if m.a.Binary != "" {
		return m.local(m.a.Binary, m.a.SHA256, m.a.Version)
	}
	m.arch()
	v := m.a.Version
	if v == "" {
		v = m.latest()
	}
	require(versionRE.MatchString(v))
	asset := "kat-" + v + "-linux-amd64"
	url := strings.TrimRight(envOr("KAT_RELEASE_BASE_URL", releaseBase), "/") + "/v" + v + "/" + asset
	fmt.Fprintln(m.out, "▶ 下载 Kat "+v+"："+asset)
	sums := httpGet(url+".sha256", 4096, 30*time.Second)
	re := regexp.MustCompile(`^([0-9a-f]{64})  (\S+)\n?$`)
	match := re.FindSubmatch(sums)
	if match == nil || string(match[2]) != asset {
		fail(".sha256 文件内容或文件名不符；未做任何改动")
	}
	b := httpGet(url, 256<<20, 300*time.Second)
	digest := string(match[1])
	if hash(b) != digest || (m.a.SHA256 != "" && digest != m.a.SHA256) {
		fail("Kat SHA256 校验失败；未做任何改动")
	}
	p := filepath.Join(m.scratch(), asset)
	writeNew(p, b, 0755)
	require(reportedVersion(p) == v)
	fmt.Fprintln(m.out, "▶ SHA256 校验通过："+digest)
	return candidate{p, v, digest, "release"}
}
func (m *manager) place(c candidate) string {
	must(os.MkdirAll(m.owned("/usr/local/bin"), 0755))
	f, e := os.CreateTemp(m.owned("/usr/local/bin"), ".kat.new-")
	must(e)
	p := f.Name()
	must(f.Close())
	b := readFile(c.Path, false, false, 256<<20)
	atomicWrite(p, b, 0755)
	if fileHash(p) != c.Digest {
		os.Remove(p)
		fail("写入内核前校验失败")
	}
	return p
}

// acquire stages but does not commit the binary. A new installation uses this
// very executable, not a Python/bootstrap downloader. Existing different cores
// can only be replaced through update's rollback transaction.
func (m *manager) acquire() (candidate, obj, bool) {
	r := m.managedKernel(false)
	a := m.a
	if r != nil {
		digest := str(r["sha256"])
		if a.Version != "" && a.Version != str(r["version"]) {
			fail("已有不同版本受管内核；请先用 kat manage update")
		}
		if a.Binary != "" {
			executable(a.Binary)
			require(hexRE.MatchString(a.SHA256) && fileHash(a.Binary) == a.SHA256)
			if a.SHA256 != digest {
				fail("与已安装内核不同；请用 kat manage update --binary ... --sha256 ...")
			}
		} else {
			if fileHash(m.self) != digest {
				fail("当前运行的二进制与已安装内核不同；请使用 kat manage update")
			}
			if a.SHA256 != "" && a.SHA256 != digest {
				fail("--sha256 与已安装受管内核不符")
			}
		}
		return candidate{m.owned(binPath), str(r["version"]), digest, fmt.Sprint(r["source"])}, r, false
	}
	var c candidate
	if a.Binary != "" {
		c = m.local(a.Binary, a.SHA256, a.Version)
	} else {
		if a.SHA256 == "" {
			fail("首次自安装需要 --sha256 确认当前二进制摘要")
		}
		c = m.local(m.self, a.SHA256, a.Version)
		c.Source = "self"
	}
	r = obj{"version": c.Version, "sha256": c.Digest, "source": c.Source}
	return c, r, true
}
func (m *manager) removeKernel(digest string) {
	require(m.managedKernel(true)["sha256"] == digest)
	must(os.Remove(m.owned(binPath)))
	must(os.Remove(m.owned(recordPath)))
	if trace(m.t("/usr/local/bin/kat.rollback")) {
		fmt.Fprintln(m.out, "⚠ 旧回滚文件无可信摘要，已保留：/usr/local/bin/kat.rollback")
	}
}
func (m *manager) update() {
	m.noEdit()
	r := m.managedKernel(true)
	for _, d := range systemDirs {
		paths, _ := filepath.Glob(m.t(d + "/kat-*.service"))
		for _, p := range paths {
			if strings.Contains(string(readOwned(p)), binPath) {
				fail("旧/非受管单元仍引用共享内核；已拒绝更新")
			}
		}
	}
	item := m.shared()
	m.prepareState()
	if m.a.Binary == "" {
		m.arch()
		v := m.a.Version
		if v == "" {
			v = m.latest()
		}
		if v == r["version"] && r["source"] != "local" && (m.a.SHA256 == "" || m.a.SHA256 == r["sha256"]) {
			fmt.Fprintln(m.out, "✓ 当前内核已是 "+v+"，未做任何改动")
			return
		}
		m.a.Version = v
	}
	c := m.candidate()
	if c.Digest == r["sha256"] {
		fmt.Fprintln(m.out, "✓ 当前内核已是 "+c.Version+"，未做任何改动")
		return
	}
	if !atLeast(c.Version, 0, 8, 4) {
		fail("共享布局需要 Kat ≥ 0.8.4，不支持降到旧内核")
	}
	if item != nil {
		m.check(c.Path, item.Data, nil)
	}
	staged := m.place(c)
	defer os.Remove(staged)
	hold := m.owned(fmt.Sprintf("/usr/local/bin/.kat.old-%d", os.Getpid()))
	must(os.Link(m.owned(binPath), hold))
	defer os.Remove(hold)
	oldRecord := secret(m.owned(recordPath))
	state := unitState{}
	if item != nil {
		state = m.unitState("kat.service")
	}
	must(os.Rename(staged, m.owned(binPath)))
	attempted := false
	e := attempt(func() {
		m.fault("exchange-units")
		if item != nil {
			raw := strings.Replace(item.Raw, "# KatManagerSHA256="+item.Digest, "# KatManagerSHA256="+c.Digest, 1)
			sharedUnit(raw)
			atomicWrite(m.owned(servicePath), []byte(raw), 0644)
		}
		m.fault("exchange-record")
		m.writeRecord(obj{"version": c.Version, "sha256": c.Digest, "source": c.Source})
		m.ctl(true, "daemon-reload")
		if item != nil && (state.Active == "active" || state.Active == "") {
			attempted = true
			m.effective("kat.service", true)
			m.ctl(true, "restart", "kat.service")
			require(m.waitActive("kat.service"))
		}
	})
	if e != nil {
		back := attempt(func() {
			must(os.Rename(hold, m.owned(binPath)))
			if item != nil {
				atomicWrite(m.owned(servicePath), []byte(item.Raw), 0644)
			}
			atomicWrite(m.owned(recordPath), oldRecord, 0600)
			if item != nil {
				require(m.restore("kat.service", state, attempted))
			} else {
				m.ctl(true, "daemon-reload")
			}
		})
		if back != nil {
			fail("Kat 内核更新失败；回滚不完整，请人工检查文件与上述实际服务状态")
		}
		fail("Kat 内核更新失败；已自动回到旧内核，恢复后的服务状态正常")
	}
	fmt.Fprintln(m.out, "✓ Kat 内核更新完成："+str(r["version"])+" -> "+c.Version)
}
