//go:build linux

package katmgr

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func trace(p string) bool { _, e := os.Lstat(p); return !os.IsNotExist(e) }
func trustedDir(p string, sticky bool) {
	st, e := os.Lstat(p)
	must(e)
	s, ok := st.Sys().(*syscall.Stat_t)
	require(ok)
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || int(s.Uid) != os.Geteuid() || (st.Mode().Perm()&0022 != 0 && !(sticky && st.Mode()&os.ModeSticky != 0)) {
		fail("目录属主或写权限不安全：" + p)
	}
}
func parents(p string, sticky bool) {
	p = filepath.Dir(p)
	if p != "/" {
		parents(p, sticky)
	}
	trustedDir(p, sticky)
}
func checked(st os.FileInfo, private bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	require(ok)
	mask := os.FileMode(0022)
	if private {
		mask = 0077
	}
	if !st.Mode().IsRegular() || int(s.Uid) != os.Geteuid() || st.Mode().Perm()&mask != 0 {
		fail("文件类型、属主或权限不安全；请人工检查")
	}
}
func readFile(p string, private, owned bool, limit int64) []byte {
	require(!dotdot(p))
	if private {
		parents(p, true)
	}
	fd, e := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	must(e)
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	st, e := f.Stat()
	must(e)
	require(st.Mode().IsRegular() && st.Mode().Perm()&0444 != 0)
	if private || owned {
		checked(st, private)
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	must(e)
	require(int64(len(b)) <= limit)
	return b
}
func secret(p string) []byte    { return readFile(p, true, true, maxBytes) }
func regular(p string) []byte   { return readFile(p, false, false, maxBytes) }
func readOwned(p string) []byte { return readFile(p, false, true, maxBytes) }
func writeNew(p string, b []byte, mode os.FileMode) {
	fd, e := unix.Open(p, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
	must(e)
	f := os.NewFile(uintptr(fd), p)
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(p)
		}
	}()
	_, e = f.Write(b)
	must(e)
	must(f.Sync())
	must(f.Close())
	ok = true
}
func atomicWrite(p string, b []byte, mode os.FileMode) {
	f, e := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".")
	must(e)
	defer os.Remove(f.Name())
	defer f.Close()
	must(f.Chmod(mode))
	_, e = f.Write(b)
	must(e)
	must(f.Sync())
	must(f.Close())
	must(os.Rename(f.Name(), p))
	syncDir(filepath.Dir(p))
}
func syncDir(p string) { f, e := os.Open(p); must(e); defer f.Close(); must(f.Sync()) }
func privateDir(p string, tighten bool) {
	require(!isLink(p))
	must(os.MkdirAll(p, 0700))
	st, e := os.Lstat(p)
	must(e)
	s := st.Sys().(*syscall.Stat_t)
	require(st.IsDir() && int(s.Uid) == os.Geteuid())
	if st.Sys().(*syscall.Stat_t).Mode&07777 != 0700 {
		require(tighten && st.Mode().Perm()&0022 == 0)
		must(os.Chmod(p, 0700))
	}
}
func isLink(p string) bool { s, e := os.Lstat(p); return e == nil && s.Mode()&os.ModeSymlink != 0 }
func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func fileHash(p string) string {
	fd, e := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	must(e)
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	st, e := f.Stat()
	must(e)
	require(st.Mode().IsRegular())
	h := sha256.New()
	_, e = io.Copy(h, io.LimitReader(f, (256<<20)+1))
	must(e)
	require(st.Size() <= 256<<20)
	return hex.EncodeToString(h.Sum(nil))
}
func executable(p string) {
	s, e := os.Lstat(p)
	must(e)
	require(s.Mode().IsRegular() && s.Mode().Perm()&0111 != 0)
}
func (m *manager) t(p string) string { return filepath.Join(m.a.Root, strings.TrimPrefix(p, "/")) }
func (m *manager) shown(p string) string {
	r, e := filepath.Rel(m.a.Root, p)
	must(e)
	require(r != ".." && !strings.HasPrefix(r, "../"))
	return "/" + r
}
func (m *manager) owned(p string) string {
	require(filepath.IsAbs(p) && !dotdot(p))
	r := m.t(p)
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := m.a.Root
	trustedDir(cur, false)
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		if !trace(cur) {
			continue
		}
		st, e := os.Lstat(cur)
		must(e)
		if i < len(parts)-1 || st.IsDir() {
			trustedDir(cur, p == lockPath && i == len(parts)-2)
		} else {
			checked(st, false)
		}
	}
	return r
}
func (m *manager) checkPrivate(p string) {
	f := m.owned(p)
	if trace(f) {
		s, e := os.Lstat(f)
		must(e)
		if !s.IsDir() || s.Sys().(*syscall.Stat_t).Mode&07777 != 0700 {
			fail(p + " 必须是权限 0700 的目录；请人工确认后 chmod 700，未做任何改动")
		}
	}
}
func (m *manager) prepareState() {
	p := m.owned(statePath)
	if trace(p) {
		st, e := os.Lstat(p)
		must(e)
		old := st.Sys().(*syscall.Stat_t).Mode & 07777
		privateDir(p, true)
		if old != 0700 {
			fmt.Fprintln(m.out, "提示：已把 "+statePath+" 的权限收紧为 0700（上一版遗留）")
		}
	}
}
func (m *manager) scratch() string {
	base, e := filepath.Abs(os.TempDir())
	must(e)
	parents(filepath.Join(base, "dummy"), true)
	p, e := os.MkdirTemp(base, "kat-manager-")
	must(e)
	m.cleanup = append(m.cleanup, func() { os.RemoveAll(p) })
	return p
}
func (m *manager) lock() {
	p := m.owned(lockPath)
	must(os.MkdirAll(filepath.Dir(p), 0755))
	fd, e := unix.Open(p, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	must(e)
	f := os.NewFile(uintptr(fd), p)
	m.cleanup = append(m.cleanup, func() { f.Close() })
	st, e := f.Stat()
	must(e)
	checked(st, true)
	require(st.Sys().(*syscall.Stat_t).Nlink == 1)
	e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if e == unix.EWOULDBLOCK {
		fmt.Fprintln(m.err, "等待另一个 Kat 管理操作结束（"+lockPath+"）…")
		e = unix.Flock(fd, unix.LOCK_EX)
	}
	must(e)
}

// cleanupScope removes only the paths a transaction created. Never recurse
// through an existing shared directory or an operator's leftover material.
func (m *manager) makeDir(p string, mode os.FileMode, created *[]string) {
	p = m.owned(p)
	missing := []string{}
	for q := p; !trace(q); q = filepath.Dir(q) {
		missing = append(missing, q)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		md := os.FileMode(0755)
		if missing[i] == p || strings.HasPrefix(m.shown(missing[i]), "/etc/kat/") {
			md = mode
		}
		must(os.Mkdir(missing[i], md))
		*created = append(*created, missing[i])
	}
	if mode == 0700 {
		m.checkPrivate(m.shown(p))
	}
}
func (m *manager) undo(created []string) bool {
	ok := true
	for i := len(created) - 1; i >= 0; i-- {
		if e := os.Remove(created[i]); e != nil && !os.IsNotExist(e) {
			ok = false
		}
	}
	return ok
}
func (m *manager) fault(p string) {
	if m.a.Offline && has(strings.Split(os.Getenv("KAT_MANAGER_TEST_FAULT"), ","), p) {
		fail("测试注入故障")
	}
}

// attempt catches only secret-free manager failures. All OS/kernel errors are
// deliberately collapsed at their source and cannot echo credentials or JSON.
func attempt(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(failure); ok {
				err = e
			} else {
				panic(r)
			}
		}
	}()
	f()
	return
}
