//go:build linux

package katmgr

import (
	"bytes"
	"os"
	"testing"
)

func TestInstallDoesNotOverwriteOrphanCertificates(t *testing.T) {
	h := newHarness(t)
	h.install("ss", 51001)
	cp, kp := h.cert()
	os.Mkdir(h.path("/etc/kat/trojan"), 0700)
	put(t, h.path("/etc/kat/trojan/cert.pem"), read(t, cp), 0644)
	put(t, h.path("/etc/kat/trojan/key.pem"), read(t, kp), 0600)
	before := read(t, h.path("/etc/kat/trojan/key.pem"))
	h.call(false, "install", "trojan", "--port", "51002")
	assert(t, bytes.Equal(before, read(t, h.path("/etc/kat/trojan/key.pem"))))
}
func TestTransientActiveDoesNotCommit(t *testing.T) {
	h := newHarness(t)
	put(t, h.stub, []byte(`#!/bin/sh
if [ "$1" = is-active ]; then
 if [ -e "$KAT_TEST_BASE/observed" ]; then echo activating; else touch "$KAT_TEST_BASE/observed"; echo active; fi
fi
`), 0755)
	m := h.manager("status")
	defer m.close()
	if m.waitActive("kat.service") {
		t.Fatal("a crash-loop's transient active state is not success")
	}
}
func TestInstallStartupFailureRemovesOnlyCreated(t *testing.T) {
	h := newHarness(t)
	h.touch("fail-start")
	h.call(false, "install", "ss", "--port", "51001", "--sha256", fileHash(h.binary))
	assert(t, !trace(h.path(binPath)) && !trace(h.path(recordPath)) && !trace(h.path(servicePath)))
	assert(t, trace(h.path(lockPath)))
}
func TestPrivateDirectoryRefusalAndStateTightening(t *testing.T) {
	h := newHarness(t)
	os.MkdirAll(h.path("/etc/kat"), 0755)
	h.call(false, "install", "ss", "--port", "51001", "--sha256", fileHash(h.binary))
	assert(t, !trace(h.path(binPath)))
	os.Chmod(h.path("/etc/kat"), os.ModeSticky|0700)
	h.call(false, "install", "ss", "--port", "51001", "--sha256", fileHash(h.binary))
	os.Chmod(h.path("/etc/kat"), 0700)
	os.MkdirAll(h.path(statePath), 0755)
	h.call(true, "install", "ss", "--port", "51001", "--sha256", fileHash(h.binary))
	st, e := os.Stat(h.path(statePath))
	if e != nil {
		t.Fatal(e)
	}
	assert(t, st.Mode().Perm() == 0700)
}
