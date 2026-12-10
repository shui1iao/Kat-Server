//go:build linux

package katmgr

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// A material can be named by a cleaned path, a supported leaf symlink or a
// hard link. Never infer independence from JSON spelling. The caller holds the
// manager lock; all parents and the opened file object must still be trusted.
type materialIdentity struct {
	Path, Resolved string
	Info           os.FileInfo
}

func (m *manager) materialIdentity(p string, missingOK bool) materialIdentity {
	require(filepath.IsAbs(p) && !dotdot(p))
	id := materialIdentity{Path: m.t(p)}
	if _, e := os.Lstat(id.Path); missingOK && os.IsNotExist(e) {
		return id
	}
	parents(id.Path, true)
	trustedDir(filepath.Dir(id.Path), false)
	resolved, e := filepath.EvalSymlinks(id.Path)
	must(e)
	relative, e := filepath.Rel(m.a.Root, resolved)
	must(e)
	require(relative != ".." && !strings.HasPrefix(relative, "../"))
	parents(resolved, true)
	trustedDir(filepath.Dir(resolved), false)
	fd, e := unix.Open(resolved, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	must(e)
	f := os.NewFile(uintptr(fd), resolved)
	defer f.Close()
	id.Info, e = f.Stat()
	must(e)
	checked(id.Info, false)
	id.Resolved = resolved
	return id
}

// Unknown/missing/untrusted references protect the material, too. This single
// rule guards both purge and replacement, including readonly TLS shapes.
func (m *manager) materialReferenced(data obj, exclude, target string) bool {
	referenced := false
	err := attempt(func() {
		candidate := m.materialIdentity(target, true)
		compare := func(v any) {
			if v == nil || v == "" {
				return
			}
			ref := m.materialIdentity(text(v), false)
			if candidate.Path == ref.Path || candidate.Resolved != "" && candidate.Resolved == ref.Resolved || candidate.Info != nil && os.SameFile(candidate.Info, ref.Info) {
				referenced = true
			}
		}
		pair := func(p obj) {
			for _, key := range []string{"cert", "key"} {
				if v, ok := p[key]; ok {
					compare(v)
				}
			}
		}
		for _, v := range array(data["inbounds"]) {
			in := object(v)
			if exclude != "" && in["name"] == exclude {
				continue
			}
			if v, ok := in["tls"]; ok && v != nil {
				tls := object(v)
				pair(tls)
				if v, ok := tls["certificates"]; ok {
					for _, v := range array(v) {
						pair(object(v))
					}
				}
				if v, ok := tls["acme"]; ok && v != nil {
					acme := object(v)
					if v, ok := acme["directory_ca"]; ok {
						compare(v)
					}
					if v, ok := acme["dns"]; ok && v != nil {
						if v, ok := object(v)["api_token_file"]; ok {
							compare(v)
						}
					}
				}
			}
		}
	})
	return err != nil || referenced
}
