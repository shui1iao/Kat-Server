//go:build linux

package katmgr

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each alias is accepted by the real kernel check, not just the managed shape
// reader. A readonly certificates[] node must protect material as well.
func TestCertificateAliasesProtectPurgeAndReplacement(t *testing.T) {
	for _, alias := range []string{"double-slash", "leaf-symlink", "hardlink", "certificates-list"} {
		for _, action := range []string{"purge", "replace"} {
			t.Run(alias+"/"+action, func(t *testing.T) {
				h := newHarness(t)
				h.install("trojan", 40443)
				d := h.data()
				extra := object(clone(array(d["inbounds"])[0]))
				extra["name"] = "trojan-extra"
				extra["listen"] = "0.0.0.0:40444"
				pair := object(extra["tls"])
				for _, f := range []string{"cert", "key"} {
					original := "/etc/kat/trojan/" + f + ".pem"
					switch alias {
					case "double-slash":
						pair[f] = "/etc/kat//trojan/" + f + ".pem"
					case "leaf-symlink", "hardlink":
						target := "/etc/kat/aliases/" + f + ".pem"
						if e := os.MkdirAll(h.path("/etc/kat/aliases"), 0700); e != nil {
							t.Fatal(e)
						}
						var e error
						if alias == "hardlink" {
							e = os.Link(h.path(original), h.path(target))
						} else {
							e = os.Symlink("../trojan/"+f+".pem", h.path(target))
						}
						if e != nil {
							t.Fatal(e)
						}
						pair[f] = target
					}
				}
				if alias == "certificates-list" {
					base := obj{}
					for _, f := range []string{"cert", "key"} {
						target := "/etc/kat/aliases/" + f + ".pem"
						put(t, h.path(target), read(t, h.path("/etc/kat/trojan/"+f+".pem")), 0600)
						base[f] = target
						pair[f] = "/etc/kat//trojan/" + f + ".pem"
					}
					base["certificates"] = []any{pair}
					extra["tls"] = base
				}
				d["inbounds"] = append(array(d["inbounds"]), extra)
				put(t, h.path(configPath), encode(d), 0600)
				raw := string(read(t, h.path(servicePath)))
				raw = replaceMarks(raw, "trojan-extra", "self-signed", "", "", false)
				put(t, h.path(servicePath), []byte(raw), 0644)
				h.call(true, "status")
				cp, kp := h.path("/etc/kat/trojan/cert.pem"), h.path("/etc/kat/trojan/key.pem")
				cert, key := read(t, cp), read(t, kp)
				if action == "purge" {
					h.call(true, "uninstall", "trojan", "--name", "trojan", "--purge", "--yes")
					assert(t, trace(cp) && trace(kp), "shared material deleted")
					h.call(true, "status")
				} else {
					c, k := h.cert()
					h.call(false, "modify", "trojan", "--name", "trojan", "--cert", c, "--key", k)
				}
				assert(t, bytes.Equal(cert, read(t, cp)) && bytes.Equal(key, read(t, kp)), "shared material overwritten")
			})
		}
	}
}

func failControl(t *testing.T, h *harness, command string, noop bool) {
	t.Helper()
	original := h.stub + "-real"
	if e := os.Rename(h.stub, original); e != nil {
		t.Fatal(e)
	}
	exit := "exit 1"
	if noop {
		exit = "exit 0"
	}
	put(t, h.stub, []byte("#!/bin/sh\nif [ \"$1\" = \""+command+"\" ]; then "+exit+"; fi\nexec \""+original+"\" \"$@\"\n"), 0755)
}
func TestRestoreChecksCommandsAndFinalState(t *testing.T) {
	for _, c := range []string{"enable", "disable", "daemon-reload", "restart", "stop", "enable-noop", "is-enabled", "is-active"} {
		t.Run(c, func(t *testing.T) {
			h := newHarness(t)
			h.install("ss", 51001)
			expected := unitState{"enabled", "active"}
			initial := unitState{"disabled", "inactive"}
			if c == "disable" || c == "stop" {
				expected = unitState{"disabled", "inactive"}
				initial = unitState{"enabled", "active"}
			}
			put(t, filepath.Join(h.base, "kat.service.enabled"), []byte(initial.Enabled+"\n"), 0600)
			put(t, filepath.Join(h.base, "kat.service.active"), []byte(initial.Active+"\n"), 0600)
			failControl(t, h, strings.TrimSuffix(c, "-noop"), c == "enable-noop")
			m := h.manager("status")
			defer m.close()
			assert(t, !m.restore("kat.service", expected, true), "false rollback success", c)
			report := h.err.String()
			assert(t, strings.Contains(report, "回滚不完整") && strings.Contains(report, "实际 enabled="), report)
		})
	}
}
func TestUninstallRollbackReportsIncomplete(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 51001)
	failControl(t, h, "enable", false)
	t.Setenv("KAT_MANAGER_TEST_FAULT", "uninstall-stash")
	message := h.call(false, "uninstall", "ss", "--yes")
	assert(t, strings.Contains(message, "回滚不完整") && !strings.Contains(message, "已恢复原状态"), message)
	assert(t, strings.Contains(h.err.String(), "实际 enabled=disabled active=active"), h.err.String())
	assert(t, trace(h.path(configPath)) && trace(h.path(servicePath)))
}
func TestSourcePinIndependentFromUpdateCandidate(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 51001)
	candidate := filepath.Join(h.base, "candidate")
	put(t, candidate, append(read(t, h.binary), []byte("# different candidate\n")...), 0755)
	m := h.manager("update", "--binary", candidate, "--sha256", fileHash(candidate))
	defer m.close()
	t.Setenv("KAT_MANAGE_SOURCE_SHA256", fileHash(h.binary))
	assert(t, attempt(func() { m.sourceSHA(); m.run() }) == nil, "source pin must not constrain update target")
	assert(t, fileHash(h.path(binPath)) == fileHash(candidate))
	t.Setenv("KAT_MANAGE_SOURCE_SHA256", strings.Repeat("0", 64))
	assert(t, attempt(m.sourceSHA) != nil, "invalid source still rejected")
}
func TestSourcePinIndependentFromExplicitInstallBinary(t *testing.T) {
	h := newHarness(t)
	candidate := filepath.Join(h.base, "candidate")
	put(t, candidate, append(read(t, h.binary), []byte("# explicit candidate\n")...), 0755)
	m := h.manager("install", "ss", "--port", "51001", "--binary", candidate, "--sha256", fileHash(candidate))
	defer m.close()
	t.Setenv("KAT_MANAGE_SOURCE_SHA256", fileHash(h.binary))
	assert(t, attempt(func() { m.sourceSHA(); m.run() }) == nil, "explicit candidate has its own pin")
	assert(t, fileHash(h.path(binPath)) == fileHash(candidate))
}
func TestReleaseTitleMatchesVersion(t *testing.T) {
	title := strings.TrimSpace(string(read(t, "../../release-title.txt")))
	assert(t, title == "Kat-Server v0.9.0", title)
}

func TestUncertainTLSReferencesProtectMaterial(t *testing.T) {
	for _, mode := range []string{"missing", "dangling-link", "unsafe-parent", "outside-root", "unsafe-file"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.install("trojan", 40443)
			ref := "/etc/kat/refs/cert.pem"
			put(t, h.path(ref), read(t, h.path("/etc/kat/trojan/cert.pem")), 0600)
			switch mode {
			case "missing":
				os.Remove(h.path(ref))
			case "dangling-link":
				os.Remove(h.path(ref))
				os.Symlink("missing", h.path(ref))
			case "outside-root":
				os.Remove(h.path(ref))
				os.Symlink(h.binary, h.path(ref))
			case "unsafe-parent":
				os.Chmod(filepath.Dir(h.path(ref)), 0777)
			case "unsafe-file":
				os.Chmod(h.path(ref), 0666)
			}
			m := h.manager("status")
			defer m.close()
			d := obj{"inbounds": []any{obj{"name": "other", "tls": obj{"cert": ref}}}}
			assert(t, m.materialReferenced(d, "", "/etc/kat/trojan/cert.pem"), "unknown reference must preserve material")
		})
	}
}
func TestUpdateRollbackReportsControlFailure(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 51001)
	candidate := filepath.Join(h.base, "candidate")
	put(t, candidate, append(read(t, h.binary), []byte("# new\n")...), 0755)
	failControl(t, h, "daemon-reload", false)
	t.Setenv("KAT_MANAGER_TEST_FAULT", "exchange-record")
	message := h.call(false, "update", "--binary", candidate, "--sha256", fileHash(candidate))
	assert(t, strings.Contains(message, "回滚不完整"), message)
	assert(t, fileHash(h.path(binPath)) == fileHash(h.binary))
	assert(t, strings.Contains(h.err.String(), "实际 enabled=enabled active=active") && strings.Contains(h.err.String(), "daemon-reload"), h.err.String())
}
func TestMigrateRollbackContinuesAfterRestoreFailure(t *testing.T) {
	h := newHarness(t)
	h.legacy(false)
	original := h.stub + "-real"
	os.Rename(h.stub, original)
	put(t, h.stub, []byte("#!/bin/sh\nif [ \"$1\" = enable ] && [ \"$2\" != --now ]; then exit 1; fi\nexec \""+original+"\" \"$@\"\n"), 0755)
	t.Setenv("KAT_MANAGER_TEST_FAULT", "migrate-delete")
	message := h.call(false, "migrate")
	assert(t, strings.Contains(message, "回滚不完整"), message)
	for _, name := range []string{"anytls", "ss"} {
		assert(t, strings.Contains(h.err.String(), "回滚不完整：kat-"+name+".service"), h.err.String())
		assert(t, string(read(t, filepath.Join(h.base, "kat-"+name+".service.active"))) == "active\n")
	}
}
func TestRestoreRejectsFailedStateQueryWithOutput(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 51001)
	original := h.stub + "-real"
	os.Rename(h.stub, original)
	put(t, h.stub, []byte("#!/bin/sh\nif [ \"$1\" = is-enabled ]; then echo enabled; exit 2; fi\nexec \""+original+"\" \"$@\"\n"), 0755)
	m := h.manager("status")
	defer m.close()
	assert(t, !m.restore("kat.service", unitState{"enabled", "active"}, false))
	assert(t, strings.Contains(h.err.String(), "回读最终状态失败"), h.err.String())
}
func TestSourcePinIndependentFromReleaseTarget(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 51001)
	candidate := append(read(t, h.binary), []byte("# remote candidate\n")...)
	digest := hash(candidate)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			fmt.Fprintf(w, "%s  kat-0.9.0-linux-amd64\n", digest)
		} else {
			w.Write(candidate)
		}
	}))
	defer server.Close()
	t.Setenv("KAT_RELEASE_BASE_URL", server.URL)
	m := h.manager("update", "--version", "0.9.0", "--sha256", digest)
	defer m.close()
	t.Setenv("KAT_MANAGE_SOURCE_SHA256", fileHash(h.binary))
	assert(t, attempt(func() { m.sourceSHA(); m.run() }) == nil)
	assert(t, fileHash(h.path(binPath)) == digest)
	m.a.SHA256 = strings.Repeat("0", 64)
	assert(t, attempt(func() { m.sourceSHA(); m.candidate() }) != nil, "wrong target pin must still fail")
}
func TestLegacyUpgradeOrderAndMinimum(t *testing.T) {
	h := newHarness(t)
	h.legacy(false)
	candidate := filepath.Join(h.base, "candidate")
	put(t, candidate, append(read(t, h.binary), []byte("# new\n")...), 0755)
	message := h.call(false, "update", "--binary", candidate, "--sha256", fileHash(candidate))
	assert(t, strings.Contains(message, "检测到旧布局，请先运行 kat manage migrate"), message)
	record := object(loads(read(t, h.path(recordPath))))
	record["version"] = "0.8.3"
	put(t, h.path(recordPath), encode(record), 0600)
	h.clear()
	message = h.call(false, "migrate")
	assert(t, strings.Contains(message, "迁移需要 Kat ≥ 0.8.4") && !strings.Contains(h.calls(), "ctl stop"), message)
	record["version"] = "0.8.4"
	put(t, h.path(recordPath), encode(record), 0600)
	h.call(true, "migrate")
	h.call(true, "update", "--binary", candidate, "--sha256", fileHash(candidate))
	assert(t, fileHash(h.path(binPath)) == fileHash(candidate))
}
