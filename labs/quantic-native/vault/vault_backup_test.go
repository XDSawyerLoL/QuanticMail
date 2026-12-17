//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var backupPassword = []byte("synthetic-backup-passphrase-2026")

func privateTree(t *testing.T, files map[string]string) string {
	t.Helper()
	base := t.TempDir()
	if e := os.Chmod(base, 0o700); e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(base, "coffre")
	if e := os.Mkdir(root, 0o700); e != nil {
		t.Fatal(e)
	}
	for name, data := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if e := os.MkdirAll(filepath.Dir(full), 0o700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(full, []byte(data), 0o600); e != nil {
			t.Fatal(e)
		}
	}
	return root
}

func TestVaultBackupRoundTripRestoresPrivateCopy(t *testing.T) {
	src := privateTree(t, map[string]string{"identity.qv": "cle chiffree", "documents/a.qdoc": "doc A", "documents/b.qdoc": "doc B"})
	files, e := collectVaultBackup(src)
	if e != nil || len(files) != 3 {
		t.Fatalf("collect: %v %d", e, len(files))
	}
	archive, e := sealVaultBackup(files, backupPassword)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(archive, []byte("doc A")) || bytes.Contains(archive, []byte("identity.qv")) {
		t.Fatal("archive leaks content or names")
	}
	dir := filepath.Dir(src)
	out := filepath.Join(dir, "sauvegarde.qvb")
	if e := writeVaultBackupFile(out, archive); e != nil {
		t.Fatal(e)
	}
	if e := writeVaultBackupFile(out, archive); e == nil {
		t.Fatal("existing backup file overwritten")
	}
	info, _ := os.Stat(out)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("backup file mode %v", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(out)
	dest := filepath.Join(dir, "restaure")
	if e := restoreVaultBackup(raw, backupPassword, dest); e != nil {
		t.Fatal(e)
	}
	back, e := collectVaultBackup(dest) // also proves 0700 dirs / 0600 files
	if e != nil || len(back) != 3 || string(back["documents/b.qdoc"]) != "doc B" || string(back["identity.qv"]) != "cle chiffree" {
		t.Fatalf("restored copy differs: %v %v", e, back)
	}
	if e := restoreVaultBackup(raw, backupPassword, dest); e == nil {
		t.Fatal("restore over an existing directory accepted")
	}
	if e := restoreVaultBackup(raw, backupPassword, src); e == nil {
		t.Fatal("restore over the live vault accepted")
	}
	if got, _ := os.ReadFile(filepath.Join(src, "documents", "a.qdoc")); string(got) != "doc A" {
		t.Fatal("source vault modified")
	}
}

func TestVaultBackupRefusesWrongPassphraseAndTampering(t *testing.T) {
	archive, e := sealVaultBackup(map[string][]byte{"identity.qv": []byte("x")}, backupPassword)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	if e := restoreVaultBackup(archive, []byte("another-synthetic-passphrase-x"), filepath.Join(dir, "r")); e == nil {
		t.Fatal("wrong passphrase accepted")
	}
	for _, i := range []int{0, len(vaultBackupMagic) + 3, len(vaultBackupMagic) + 20, len(archive) - 1} {
		bad := append([]byte(nil), archive...)
		bad[i] ^= 1
		if _, e := openVaultBackup(bad, backupPassword); e == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	if _, e := openVaultBackup(archive[:len(archive)-1], backupPassword); e == nil {
		t.Fatal("truncated archive accepted")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatal("refused restore wrote to disk")
	}
	if _, e := sealVaultBackup(map[string][]byte{"a": nil}, []byte("court")); e == nil {
		t.Fatal("short passphrase accepted")
	}
}

func TestVaultBackupRefusesUnsafeNames(t *testing.T) {
	for _, name := range []string{"", "/etc/passwd", "../x", "a/../b", "a//b", "./a", `a\b`, "C:x", "a:stream", "a.", "a ", "a\x00b", strings.Repeat("a", 256)} {
		if _, e := sealVaultBackup(map[string][]byte{name: []byte("x")}, backupPassword); e == nil {
			t.Fatalf("unsafe name %q accepted", name)
		}
	}
	if _, e := sealVaultBackup(map[string][]byte{"Doc": nil, "doc": nil}, backupPassword); e == nil {
		t.Fatal("case-only duplicate accepted")
	}
	if _, e := sealVaultBackup(map[string][]byte{"a": nil, "a/b": nil}, backupPassword); e == nil {
		t.Fatal("file/directory clash accepted")
	}
	if _, e := sealVaultBackup(map[string][]byte{}, backupPassword); e == nil {
		t.Fatal("empty backup accepted")
	}
}

func TestVaultBackupCollectRefusesLinksAndOpenPermissions(t *testing.T) {
	src := privateTree(t, map[string]string{"identity.qv": "x"})
	if e := os.Symlink("/etc/hostname", filepath.Join(src, "lien")); e != nil {
		t.Fatal(e)
	}
	if _, e := collectVaultBackup(src); e == nil {
		t.Fatal("symlink silently followed or skipped")
	}
	src2 := privateTree(t, map[string]string{"identity.qv": "x"})
	os.Chmod(filepath.Join(src2, "identity.qv"), 0o644)
	if _, e := collectVaultBackup(src2); e == nil {
		t.Fatal("non-private file accepted")
	}
	src3 := privateTree(t, map[string]string{"identity.qv": "x"})
	os.Link(filepath.Join(src3, "identity.qv"), filepath.Join(src3, "copie.qv"))
	if _, e := collectVaultBackup(src3); e == nil {
		t.Fatal("hard-linked file accepted")
	}
	os.Chmod(src3, 0o755)
	if _, e := collectVaultBackup(src3); e == nil {
		t.Fatal("non-private vault directory accepted")
	}
}
