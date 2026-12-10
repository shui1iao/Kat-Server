//go:build linux

package katmgr

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type harness struct {
	t                        *testing.T
	base, root, binary, stub string
	out, err                 bytes.Buffer
	sink                     io.Writer
}

func put(t *testing.T, p string, b []byte, mode os.FileMode) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(p), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, b, mode); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(p, mode); e != nil {
		t.Fatal(e)
	}
}
func read(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, base: t.TempDir()}
	h.root = filepath.Join(h.base, "root")
	os.Mkdir(h.root, 0700)
	h.binary = filepath.Join(h.base, "kat")
	h.stub = filepath.Join(h.base, "systemctl")
	t.Setenv("KAT_TEST_BASE", h.base)
	t.Setenv("KAT_MANAGER_SETTLE_SECONDS", "0")
	t.Setenv("KAT_MANAGER_TEST_SYSTEMCTL", h.stub)
	put(t, h.binary, []byte(`#!/bin/sh
if [ "$1" = version ]; then echo 'kat 0.9.0'; exit 0; fi
echo "kat $*" >> "$KAT_TEST_BASE/calls"
if [ "$1" = reload ] && [ -f "$KAT_TEST_BASE/fail-reload" ]; then rm "$KAT_TEST_BASE/fail-reload"; exit 1; fi
exit 0
`), 0755)
	put(t, h.stub, []byte(`#!/bin/sh
echo "ctl $*" >> "$KAT_TEST_BASE/calls"
cmd="$1"
for name; do :; done
e="$KAT_TEST_BASE/$name.enabled"; a="$KAT_TEST_BASE/$name.active"
case "$cmd" in
 is-enabled) if [ -f "$e" ]; then cat "$e"; else echo disabled; fi;;
 is-active) if [ -f "$a" ]; then cat "$a"; else echo inactive; fi;;
 enable) echo enabled > "$e"; if [ "$2" = --now ]; then
  if [ "$name" = kat.service ] && [ -f "$KAT_TEST_BASE/fail-start" ]; then rm "$KAT_TEST_BASE/fail-start"; exit 1; fi
  echo active > "$a"; fi;;
 disable) echo disabled > "$e"; if [ "$2" = --now ]; then echo inactive > "$a"; fi;;
 start|restart) if [ -f "$KAT_TEST_BASE/fail-restart" ]; then rm "$KAT_TEST_BASE/fail-restart"; echo failed > "$a"; exit 1; fi; echo active > "$a";;
 stop) echo inactive > "$a";;
esac
exit 0
`), 0755)
	return h
}
func (h *harness) manager(args ...string) *manager {
	a := parse(append(args, "--offline", "--root", h.root))
	m := newManager(a, "0.9.0", &h.out, &h.err)
	m.self = h.binary
	if h.sink != nil {
		m.out = h.sink
	}
	return m
}
func (h *harness) call(ok bool, args ...string) string {
	h.t.Helper()
	h.out.Reset()
	h.err.Reset()
	e := attempt(func() { m := h.manager(args...); defer m.close(); m.run() })
	if (e == nil) != ok {
		h.t.Fatalf("%v: error=%v output=%s stderr=%s", args, e, h.out.String(), h.err.String())
	}
	if e != nil {
		return e.Error()
	}
	return h.out.String()
}
func (h *harness) install(k string, p int) {
	h.t.Helper()
	h.call(true, "install", k, "--port", fmt.Sprint(p), "--binary", h.binary, "--sha256", fileHash(h.binary))
}
func (h *harness) path(p string) string { return filepath.Join(h.root, p) }
func (h *harness) data() obj            { return object(loads(read(h.t, h.path(configPath)))) }
func (h *harness) calls() string {
	b, _ := os.ReadFile(filepath.Join(h.base, "calls"))
	return string(b)
}
func (h *harness) clear()         { put(h.t, filepath.Join(h.base, "calls"), nil, 0600) }
func (h *harness) touch(s string) { put(h.t, filepath.Join(h.base, s), nil, 0600) }
func assert(t *testing.T, ok bool, msg ...any) {
	t.Helper()
	if !ok {
		t.Fatal(msg...)
	}
}
func eq(t *testing.T, a, b any) {
	t.Helper()
	if !bytes.Equal(encode(a), encode(b)) {
		t.Fatalf("not equal: %s != %s", encode(a), encode(b))
	}
}
func (h *harness) legacy(extra bool) map[string][]byte {
	h.install("ss", 31109)
	h.install("anytls", 53588)
	cfg := h.data()
	raw := string(read(h.t, h.path(servicePath)))
	os.Remove(h.path(servicePath))
	os.Remove(h.path(configPath))
	for _, v := range array(cfg["inbounds"]) {
		in := object(v)
		n := str(in["name"])
		delete(in, "name")
		data := obj{"inbounds": []any{in}, "limits": obj{}}
		if n == "ss" {
			data["limits"] = obj{"tcp_idle": "5m", "udp_idle": "5m"}
			data["dns"] = obj{"server": "system"}
		}
		put(h.t, h.path("/etc/kat/"+n+".json"), encode(data), 0600)
		body := raw[strings.Index(raw, "[Unit]"):]
		body = strings.ReplaceAll(body, configPath, "/etc/kat/"+n+".json")
		body = strings.ReplaceAll(body, "ExecReload=/bin/kill -HUP $MAINPID\n", "")
		marks := "# KatManagerSHA256=" + fileHash(h.binary) + "\n"
		if n == "anytls" {
			marks += "# KatManagerTLS=random-insecure\n"
		}
		put(h.t, h.path("/etc/systemd/system/kat-"+n+".service"), []byte(marks+body), 0644)
	}
	names := []string{"ss", "anytls"}
	if extra {
		data := object(loads(read(h.t, h.path("/etc/kat/anytls.json"))))
		object(array(data["inbounds"])[0])["listen"] = "0.0.0.0:53589"
		put(h.t, h.path("/etc/kat/anytls-taipei101.json"), encode(data), 0600)
		raw := read(h.t, h.path("/etc/systemd/system/kat-anytls.service"))
		put(h.t, h.path("/etc/systemd/system/kat-anytls-taipei101.service"), bytes.ReplaceAll(raw, []byte("anytls.json"), []byte("anytls-taipei101.json")), 0644)
		names = append(names, "anytls-taipei101")
	}
	for _, n := range names {
		put(h.t, filepath.Join(h.base, "kat-"+n+".service.enabled"), []byte("enabled\n"), 0600)
		put(h.t, filepath.Join(h.base, "kat-"+n+".service.active"), []byte("active\n"), 0600)
	}
	h.clear()
	saved := map[string][]byte{}
	filepath.WalkDir(h.path("/etc"), func(p string, d os.DirEntry, e error) error {
		if e == nil && !d.IsDir() {
			saved[p] = read(h.t, p)
		}
		return e
	})
	return saved
}
func (h *harness) restored(saved map[string][]byte) {
	h.t.Helper()
	assert(h.t, !trace(h.path(servicePath)) && !trace(h.path(configPath)))
	for p, b := range saved {
		assert(h.t, bytes.Equal(read(h.t, p), b), p)
	}
	for _, n := range []string{"ss", "anytls", "anytls-taipei101"} {
		assert(h.t, string(read(h.t, filepath.Join(h.base, "kat-"+n+".service.active"))) == "active\n")
	}
}

// These named regressions port the Python v0.2.0 suite. Python syntax/pinned
// helper checking is replaced by a native dependency test; extra-node readonly
// expectations are intentionally replaced with the new name-selection contract.
func TestInstallTwoInOneFile(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	h.install("anytls", 53588)
	eq(t, h.data()["limits"], obj{"tcp_idle": "5m", "udp_idle": "5m"})
	assert(t, len(array(h.data()["inbounds"])) == 2)
	s, _ := os.Stat(h.path(configPath))
	assert(t, s.Mode().Perm() == 0600)
	assert(t, strings.Count(h.calls(), "ctl enable --now kat.service") == 1 && strings.Contains(h.calls(), "kat reload -c"))
}
func TestModifyReloadPreservesOtherInbound(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	h.install("anytls", 53588)
	other := array(h.data()["inbounds"])[1]
	h.clear()
	h.call(true, "modify", "ss", "--port", "31110")
	eq(t, other, array(h.data()["inbounds"])[1])
	assert(t, !strings.Contains(h.calls(), "ctl restart") && strings.Contains(h.calls(), "kat reload"))
}
func TestReloadFailureRestoresBytes(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	before := read(t, h.path(configPath))
	h.touch("fail-reload")
	h.clear()
	h.call(false, "modify", "ss", "--port", "31110")
	assert(t, bytes.Equal(before, read(t, h.path(configPath))))
	assert(t, strings.Count(h.calls(), "kat reload") == 2 && !strings.Contains(h.calls(), "ctl restart"))
}
func TestAppendFailureRestoresUnitAndConfig(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	cfg, unit := read(t, h.path(configPath)), read(t, h.path(servicePath))
	h.touch("fail-reload")
	h.call(false, "install", "anytls", "--port", "53588")
	assert(t, bytes.Equal(cfg, read(t, h.path(configPath))) && bytes.Equal(unit, read(t, h.path(servicePath))))
}
func TestUninstallLastKeepKernel(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	h.call(true, "uninstall", "ss")
	assert(t, !trace(h.path(servicePath)) && !trace(h.path(configPath)) && trace(h.path(binPath)))
	assert(t, strings.Contains(h.calls(), "ctl stop kat.service") && strings.Contains(h.calls(), "ctl disable kat.service"))
}
func TestUninstallLastPurge(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	h.call(true, "uninstall", "ss", "--purge")
	assert(t, !trace(h.path(binPath)) && !trace(h.path(recordPath)))
}
func TestUninstallFailureRestores(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	cfg := read(t, h.path(configPath))
	t.Setenv("KAT_MANAGER_TEST_FAULT", "uninstall-stash")
	h.call(false, "uninstall", "ss")
	assert(t, bytes.Equal(cfg, read(t, h.path(configPath))))
}
func TestMigrationSuccessIdempotence(t *testing.T) {
	h := newHarness(t)
	saved := h.legacy(true)
	h.call(true, "migrate")
	data := h.data()
	assert(t, len(array(data["inbounds"])) == 3)
	eq(t, data["dns"], obj{"server": "system"})
	eq(t, data["limits"], obj{"tcp_idle": "5m", "udp_idle": "5m"})
	backups, _ := filepath.Glob(h.path(statePath + "/migrate-backup-*"))
	assert(t, len(backups) == 1)
	for p, b := range saved {
		assert(t, bytes.Equal(b, read(t, filepath.Join(backups[0], filepath.Base(p)))))
	}
	assert(t, strings.Contains(h.call(true, "migrate"), "无需迁移"))
}
func TestDryRunRedactsWritesNothing(t *testing.T) {
	h := newHarness(t)
	saved := h.legacy(true)
	before := tree(h.root)
	out := h.call(true, "migrate", "--dry-run")
	assert(t, strings.Contains(out, "***") && strings.Contains(out, "kat-anytls-taipei101.service"))
	eq(t, before, tree(h.root))
	for p, b := range saved {
		assert(t, bytes.Equal(b, read(t, p)))
	}
}
func tree(root string) []any {
	r := []any{}
	filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error { r = append(r, p); return nil })
	return r
}
func TestMigrationRejectLimitsConflict(t *testing.T) {
	h := newHarness(t)
	h.legacy(true)
	p := h.path("/etc/kat/anytls.json")
	d := object(loads(read(t, p)))
	d["limits"] = obj{"tcp_idle": "10m"}
	put(t, p, encode(d), 0600)
	s := h.call(false, "migrate")
	assert(t, strings.Contains(s, "limits.tcp_idle") && !strings.Contains(h.calls(), "ctl stop"))
	b, _ := filepath.Glob(h.path(statePath + "/migrate-backup-*"))
	assert(t, len(b) == 0)
}
func TestMigrationRejectDNSConflict(t *testing.T) {
	h := newHarness(t)
	h.legacy(true)
	p := h.path("/etc/kat/anytls.json")
	d := object(loads(read(t, p)))
	d["dns"] = obj{"server": "8.8.8.8"}
	put(t, p, encode(d), 0600)
	h.call(false, "migrate")
	assert(t, !strings.Contains(h.calls(), "ctl stop"))
}
func badLegacy(t *testing.T, f func(*harness)) {
	h := newHarness(t)
	h.legacy(true)
	f(h)
	h.call(false, "migrate")
	assert(t, !strings.Contains(h.calls(), "ctl stop"))
}
func changeUnit(h *harness, f func(string) string) {
	p := h.path("/etc/systemd/system/kat-anytls.service")
	put(h.t, p, []byte(f(string(read(h.t, p)))), 0644)
}
func TestMigrationRejectBadMarker(t *testing.T) {
	badLegacy(t, func(h *harness) { changeUnit(h, func(s string) string { return s + "# KatManagerUnknown=yes\n" }) })
}
func TestMigrationRejectDuplicateMarker(t *testing.T) {
	badLegacy(t, func(h *harness) {
		changeUnit(h, func(s string) string { return s + "# KatManagerTLS=random-insecure\n" })
	})
}
func TestMigrationRejectBadHash(t *testing.T) {
	badLegacy(t, func(h *harness) {
		changeUnit(h, func(s string) string { return strings.ReplaceAll(s, fileHash(h.binary), strings.Repeat("0", 64)) })
	})
}
func TestMigrationRejectWrongBinary(t *testing.T) {
	badLegacy(t, func(h *harness) {
		changeUnit(h, func(s string) string { return strings.ReplaceAll(s, binPath, "/opt/kat") })
	})
}
func TestMigrationRejectMalformedJSON(t *testing.T) {
	badLegacy(t, func(h *harness) { put(t, h.path("/etc/kat/anytls.json"), []byte("{oops"), 0600) })
}
func TestMigrationRejectDropIn(t *testing.T) {
	badLegacy(t, func(h *harness) { os.Mkdir(h.path("/etc/systemd/system/kat-anytls-taipei101.service.d"), 0755) })
}
func TestMigrationStartRollback(t *testing.T) {
	h := newHarness(t)
	saved := h.legacy(true)
	h.touch("fail-start")
	h.call(false, "migrate")
	h.restored(saved)
}
func TestMigrationDeleteRollback(t *testing.T) {
	h := newHarness(t)
	saved := h.legacy(true)
	t.Setenv("KAT_MANAGER_TEST_FAULT", "migrate-delete")
	h.call(false, "migrate")
	h.restored(saved)
}
func TestMigrationListenerRollback(t *testing.T) {
	h := newHarness(t)
	saved := h.legacy(true)
	t.Setenv("KAT_MANAGER_TEST_FAULT", "migrate-listeners")
	h.call(false, "migrate")
	h.restored(saved)
}
func TestExtraInboundPreserved(t *testing.T) {
	h := newHarness(t)
	h.legacy(true)
	h.call(true, "migrate")
	extra := array(h.data()["inbounds"])[1]
	h.call(true, "modify", "ss", "--port", "31110")
	h.install("socks5", 41080)
	h.call(true, "uninstall", "socks5", "--purge")
	h.call(true, "uninstall", "anytls", "--name", "anytls", "--purge")
	h.call(true, "uninstall", "ss", "--purge")
	eq(t, h.data()["inbounds"], []any{extra})
	assert(t, strings.Contains(h.call(true, "view"), "anytls://"))
	h.call(true, "modify", "anytls", "--name", "anytls-taipei101", "--port", "50001")
}
func TestLegacyMutationsBlocked(t *testing.T) {
	h := newHarness(t)
	h.legacy(true)
	for _, args := range [][]string{{"install", "socks5"}, {"modify", "ss", "--port", "31110"}, {"uninstall", "ss"}, {"start"}, {"stop", "ss"}, {"restart"}, {"update"}} {
		assert(t, strings.Contains(h.call(false, args...), "kat manage migrate"))
	}
	assert(t, !strings.Contains(h.calls(), "ctl stop"))
	assert(t, strings.Contains(h.call(true, "view", "ss"), "旧布局"))
}
func TestPortConflictOtherInbound(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	h.install("anytls", 53588)
	h.call(false, "modify", "ss", "--port", "53588")
	h.call(false, "install", "socks5", "--port", "53588")
}
func TestSharedSymlinkRejected(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	p := h.path(configPath)
	b := read(t, p)
	os.Remove(p)
	target := filepath.Join(h.base, "elsewhere")
	put(t, target, b, 0600)
	os.Symlink(target, p)
	h.call(false, "modify", "ss", "--port", "31110")
	h.call(false, "logs")
}
func TestSharedUnknownMarkerExecStartRejected(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	p := h.path(servicePath)
	orig := read(t, p)
	for _, b := range [][]byte{append(append([]byte{}, orig...), []byte("# KatManagerUnknown=yes\n")...), bytes.ReplaceAll(orig, []byte("config.json"), []byte("ss.json"))} {
		put(t, p, b, 0644)
		h.call(false, "modify", "ss", "--port", "31110")
	}
}
func TestGlobalServiceWarning(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	assert(t, strings.Contains(h.call(true, "stop", "ss"), "会影响所有协议"))
	h.call(true, "start")
	assert(t, strings.Contains(h.calls(), "ctl start kat.service"))
}
func TestUpdateOnceAndRollback(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	h.install("anytls", 53588)
	candidate := filepath.Join(h.base, "kat-new")
	put(t, candidate, append(read(t, h.binary), []byte("\n# update\n")...), 0755)
	h.clear()
	h.call(true, "update", "--binary", candidate, "--sha256", fileHash(candidate))
	assert(t, strings.Count(h.calls(), "ctl restart kat.service") == 1)
	t.Setenv("KAT_MANAGER_TEST_FAULT", "exchange-record")
	h.call(false, "update", "--binary", h.binary, "--sha256", fileHash(h.binary))
	assert(t, fileHash(h.path(binPath)) == fileHash(candidate))
}
func (h *harness) cert() (string, string) {
	c, k := selfSigned()
	cp, kp := filepath.Join(h.base, "cert.pem"), filepath.Join(h.base, "key.pem")
	put(h.t, cp, c, 0644)
	put(h.t, kp, k, 0600)
	return cp, kp
}
func TestModifyTLSReloadOnly(t *testing.T) {
	h := newHarness(t)
	h.install("anytls", 53588)
	cp, kp := h.cert()
	h.clear()
	h.call(true, "modify", "anytls", "--cert", cp, "--key", kp, "--tls-policy", "legacy-insecure", "--ack-certificate-change")
	assert(t, bytes.Equal(read(t, kp), read(t, h.path("/etc/kat/anytls/key.pem"))))
	assert(t, !strings.Contains(h.calls(), "ctl restart") && strings.Contains(h.calls(), "kat reload"))
	h.call(true, "modify", "anytls", "--tls-policy", "random-insecure", "--ack-certificate-change")
	_, exists := object(array(h.data()["inbounds"])[0])["tls"]
	assert(t, !exists && trace(h.path("/etc/kat/anytls/key.pem")))
}
func TestModifyCertificateFailureRestores(t *testing.T) {
	h := newHarness(t)
	h.install("trojan", 40443)
	paths := []string{configPath, servicePath, "/etc/kat/trojan/cert.pem", "/etc/kat/trojan/key.pem"}
	saved := map[string][]byte{}
	for _, p := range paths {
		saved[p] = read(t, h.path(p))
	}
	cp, kp := h.cert()
	h.touch("fail-reload")
	h.call(false, "modify", "trojan", "--cert", cp, "--key", kp)
	for p, b := range saved {
		assert(t, bytes.Equal(b, read(t, h.path(p))), p)
	}
}
func TestSharedCertificateReferencePreserved(t *testing.T) {
	h := newHarness(t)
	h.install("trojan", 40443)
	d := h.data()
	extra := object(clone(array(d["inbounds"])[0]))
	extra["name"] = "trojan-extra"
	extra["listen"] = "0.0.0.0:40444"
	d["inbounds"] = append(array(d["inbounds"]), extra)
	put(t, h.path(configPath), encode(d), 0600)
	h.call(true, "uninstall", "trojan", "--name", "trojan", "--purge")
	assert(t, trace(h.path("/etc/kat/trojan/key.pem")))
	eq(t, h.data()["inbounds"], []any{extra})
}
func TestMigratePreservesAdopted(t *testing.T) {
	h := newHarness(t)
	h.legacy(true)
	p := h.path("/etc/systemd/system/kat-anytls-taipei101.service")
	put(t, p, append(read(t, p), []byte("# KatManagerAdopted=20261001T000000Z\n")...), 0644)
	h.call(true, "migrate")
	h.call(true, "modify", "ss", "--port", "31110")
	assert(t, strings.Contains(string(read(t, h.path(servicePath))), "# KatManagerAdopted.anytls-taipei101=20261001T000000Z"))
}
func TestLegacyLogsInvalidJSON(t *testing.T) {
	h := newHarness(t)
	h.legacy(true)
	put(t, h.path("/etc/kat/ss.json"), []byte("{oops"), 0600)
	assert(t, strings.Contains(h.call(true, "logs", "ss"), "journalctl --unit kat-ss.service"))
}
func TestMigrateUnitNamedConfig(t *testing.T) {
	h := newHarness(t)
	h.legacy(true)
	p := h.path("/etc/systemd/system/kat-anytls-taipei101.service")
	b := read(t, p)
	os.Remove(p)
	put(t, h.path("/etc/systemd/system/kat-config.service"), bytes.ReplaceAll(b, []byte("anytls-taipei101.json"), []byte("config.json")), 0644)
	os.Rename(h.path("/etc/kat/anytls-taipei101.json"), h.path(configPath))
	h.call(true, "migrate")
	assert(t, len(array(h.data()["inbounds"])) == 3)
}
func TestDualStackListenerVerification(t *testing.T) {
	h := newHarness(t)
	m := h.manager("status")
	defer m.close()
	put(t, h.path("/proc/net/tcp"), []byte("header\n"), 0644)
	put(t, h.path("/proc/net/tcp6"), []byte("header\n0: "+strings.Repeat("0", 32)+":D154 "+strings.Repeat("0", 32)+":0000 0A 0 0 0 0 0 1234\n"), 0644)
	os.MkdirAll(h.path("/proc/99/fd"), 0755)
	os.Symlink("socket:[1234]", h.path("/proc/99/fd/7"))
	assert(t, !m.listening("99", "0.0.0.0", 53588, false)) // no real IPv4 listener: cannot infer v6only=0
}
func TestForeignStandardUnitNotAdopted(t *testing.T) {
	h := newHarness(t)
	put(t, h.path("/etc/systemd/system/kat-ss.service"), []byte("[Service]\nExecStart=/opt/custom\n"), 0644)
	h.call(false, "install", "ss", "--port", "31109")
	assert(t, !strings.Contains(h.calls(), "ctl enable"))
}
func TestUpdateRefusesForeignSharedKernel(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 31109)
	put(t, h.path("/etc/systemd/system/kat-custom.service"), []byte("[Service]\nExecStart=/usr/local/bin/kat run /etc/custom.json\n"), 0644)
	h.call(false, "update", "--binary", h.binary, "--sha256", fileHash(h.binary))
	assert(t, !strings.Contains(h.calls(), "ctl restart"))
}

func TestCapabilities(t *testing.T) {
	var out, err bytes.Buffer
	e := Run([]string{"capabilities"}, "0.9.0", &out, &err)
	assert(t, e == nil && bytes.Count(out.Bytes(), []byte("\n")) == 1 && err.Len() == 0)
	var c struct {
		API     int `json:"manage_api"`
		Version string
		Flags   []string `json:"install_flags"`
	}
	assert(t, json.Unmarshal(out.Bytes(), &c) == nil && c.API == 1 && c.Version == "0.9.0" && has(c.Flags, "--name") && has(c.Flags, "--sha256") && has(c.Flags, "--yes"))
}
func TestMultiInboundSelection(t *testing.T) {
	h := newHarness(t)
	h.install("anytls", 51001)
	h.install("anytls", 51002)
	h.install("anytls", 51003)
	a := array(h.data()["inbounds"])
	assert(t, object(a[1])["name"] == "anytls-2" && object(a[2])["name"] == "anytls-3")
	for _, args := range [][]string{{"modify", "anytls", "--port", "51004"}, {"view", "anytls"}, {"uninstall", "anytls"}} {
		s := h.call(false, args...)
		assert(t, strings.Contains(s, "anytls-2") && strings.Contains(s, "--name"))
	}
	h.call(true, "modify", "anytls", "--name", "anytls-2", "--port", "51004")
	h.call(true, "view", "anytls", "--name", "anytls-2")
	h.call(true, "uninstall", "anytls", "--name", "anytls-2", "--purge")
	h.call(false, "install", "anytls", "--name", "anytls", "--port", "51005")
	h.install("anytls", 51006)
	assert(t, object(array(h.data()["inbounds"])[2])["name"] == "anytls-2")
}
func TestExplicitNameRulesAndPathIsolation(t *testing.T) {
	h := newHarness(t)
	for _, n := range []string{"a=b", "a b", "台北", "../x", "-name", strings.Repeat("a", 65)} {
		h.call(false, "install", "trojan", "--name", n, "--port", "51001")
	}
	h.call(true, "install", "trojan", "--name", "taipei_101.node-2", "--port", "51001", "--binary", h.binary, "--sha256", fileHash(h.binary))
	in := object(array(h.data()["inbounds"])[0])
	p := str(object(in["tls"])["key"])
	assert(t, strings.HasPrefix(p, "/etc/kat/trojan/") && !strings.Contains(p, "..") && len(strings.Split(p, "/")) == 6)
	h.call(true, "modify", "trojan", "--name", "taipei_101.node-2", "--port", "51002")
	h.call(true, "uninstall", "trojan", "--name", "taipei_101.node-2", "--purge")
}
func TestUnsupportedShapesReadOnlyPreserved(t *testing.T) {
	h := newHarness(t)
	h.install("socks5", 51001)
	d := h.data()
	in := object(array(d["inbounds"])[0])
	in["users"] = append(array(in["users"]), obj{"username": "other", "password": "another"})
	put(t, h.path(configPath), encode(d), 0600)
	assert(t, strings.Contains(h.call(true, "status"), "只读"))
	h.call(false, "modify", "socks5", "--port", "51002")
	h.install("ss", 51003)
	eq(t, array(h.data()["inbounds"])[0], in)
}
func TestMissingTLSMarkersReadOnly(t *testing.T) {
	h := newHarness(t)
	h.install("anytls", 51001)
	p := h.path(servicePath)
	put(t, p, []byte(unitText(fileHash(h.binary))), 0644)
	assert(t, strings.Contains(h.call(true, "status"), "只读"))
	h.call(false, "modify", "anytls", "--port", "51002")
	assert(t, !strings.Contains(h.call(true, "view"), "anytls://"))
}
func TestSelfInstallAndRefuseDifferent(t *testing.T) {
	h := newHarness(t)
	h.call(false, "install", "ss", "--port", "51001")
	h.call(true, "install", "ss", "--port", "51001", "--sha256", fileHash(h.binary))
	assert(t, fileHash(h.path(binPath)) == fileHash(h.binary))
	put(t, h.binary, append(read(t, h.binary), []byte("# changed\n")...), 0755)
	h.call(false, "install", "anytls", "--port", "51002")
	assert(t, len(array(h.data()["inbounds"])) == 1)
}
func TestSelfInstallFailureCleanup(t *testing.T) {
	for _, fault := range []string{"install-kernel-record", "install-write-unit"} {
		t.Run(fault, func(t *testing.T) {
			h := newHarness(t)
			t.Setenv("KAT_MANAGER_TEST_FAULT", fault)
			h.call(false, "install", "ss", "--port", "51001", "--sha256", fileHash(h.binary))
			assert(t, !trace(h.path(binPath)) && !trace(h.path(recordPath)) && !trace(h.path(configPath)))
		})
	}
}
func TestUpdateRestartFailureRollback(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 51001)
	unit, record, digest := read(t, h.path(servicePath)), read(t, h.path(recordPath)), fileHash(h.path(binPath))
	candidate := filepath.Join(h.base, "new")
	put(t, candidate, append(read(t, h.binary), []byte("# new\n")...), 0755)
	h.touch("fail-restart")
	h.call(false, "update", "--binary", candidate, "--sha256", fileHash(candidate))
	assert(t, fileHash(h.path(binPath)) == digest && bytes.Equal(unit, read(t, h.path(servicePath))) && bytes.Equal(record, read(t, h.path(recordPath))))
	assert(t, string(read(t, filepath.Join(h.base, "kat.service.active"))) == "active\n")
}
func TestUpdateStoppedStaysStopped(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 51001)
	h.call(true, "stop")
	candidate := filepath.Join(h.base, "new")
	put(t, candidate, append(read(t, h.binary), []byte("# new\n")...), 0755)
	h.clear()
	h.call(true, "update", "--binary", candidate, "--sha256", fileHash(candidate))
	assert(t, !strings.Contains(h.calls(), "ctl restart"))
}
func TestPortConflictProcAndAllInbounds(t *testing.T) {
	h := newHarness(t)
	put(t, h.path("/proc/net/tcp"), []byte("header\n0: 00000000:C739 00000000:0000 0A 0\n"), 0644)
	h.call(false, "install", "anytls", "--port", "51001", "--binary", h.binary, "--sha256", fileHash(h.binary))
	put(t, h.path("/proc/net/udp"), []byte("header\n0: 00000000:C73A 00000000:0000 07 0\n"), 0644)
	h.call(false, "install", "ss", "--port", "51002", "--binary", h.binary, "--sha256", fileHash(h.binary))
}
func TestNoInteractiveWaitAndSecretErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"--yes"}, {"install", "ss", "--port", "bad-secret"}, {"install", "socks5", "--password", "secret"}} {
		var out, err bytes.Buffer
		start := time.Now()
		e := Run(args, "0.9.0", &out, &err)
		assert(t, e != nil && time.Since(start) < time.Second)
		assert(t, !strings.Contains(e.Error(), "bad-secret") && !strings.Contains(e.Error(), "secret"))
	}
}
func TestCertificatePolicyGates(t *testing.T) {
	h := newHarness(t)
	cp, kp := h.cert()
	h.call(false, "install", "anytls", "--cert", cp, "--key", kp)
	h.call(false, "install", "trojan", "--cert", cp, "--key", kp, "--sni", "example.com")
	h.call(false, "install", "socks5", "--cert", cp, "--key", kp)
}
func TestLockSafetyAndPermissions(t *testing.T) {
	h := newHarness(t)
	m := h.manager("status")
	defer m.close()
	m.lock()
	p := h.path(lockPath)
	os.Chmod(p, 0644)
	assert(t, attempt(m.lock) != nil)
	os.Chmod(p, 0600)
	os.Link(p, p+".hard")
	assert(t, attempt(m.lock) != nil)
}
func TestUntrustedPathsRejected(t *testing.T) {
	h := newHarness(t)
	p := filepath.Join(h.base, "credential")
	put(t, p, []byte("secret"), 0644)
	assert(t, attempt(func() { secret(p) }) != nil)
	os.Chmod(p, 0600)
	link := p + ".link"
	os.Symlink(p, link)
	assert(t, attempt(func() { secret(link) }) != nil)
	assert(t, attempt(func() { newManager(options{Root: h.root}, "0.9.0", io.Discard, io.Discard) }) != nil)
}
