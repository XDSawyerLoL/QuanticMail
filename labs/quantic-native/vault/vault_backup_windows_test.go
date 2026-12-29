//go:build windows && cgo && pqopenssl

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

var winBackupPassword = []byte("synthetic-backup-passphrase-2026")

func winPrivateVaultTree(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "vault-backup-source")
	if e := winCreatePrivateDirectory(root); e != nil {
		t.Fatal(e)
	}
	if e := winCreatePrivateDirectory(filepath.Join(root, "documents")); e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string]string{
		"identity.vault":                 "synthetic encrypted identity bytes",
		"documents/0123456789abcdef.qvd": "synthetic encrypted document bytes",
	} {
		if e := winWriteNewPrivateFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data)); e != nil {
			t.Fatal(e)
		}
	}
	return root
}

func TestWindowsVaultBackupRoundTrip(t *testing.T) {
	root := winPrivateVaultTree(t)
	files, e := collectVaultBackup(root)
	if e != nil || len(files) != 2 {
		t.Fatal("collect", e, len(files))
	}
	archive, e := sealVaultBackup(files, winBackupPassword)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(archive, []byte("identity.vault")) || bytes.Contains(archive, []byte("synthetic encrypted")) {
		t.Fatal("names or contents in clear in the archive")
	}
	out := filepath.Join(t.TempDir(), "backups")
	if e := winCreatePrivateDirectory(out); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(out, "coffre.qvbackup")
	if e := writeVaultBackupFile(path, archive); e != nil {
		t.Fatal(e)
	}
	if e := writeVaultBackupFile(path, archive); e == nil {
		t.Fatal("archive overwritten")
	}
	raw, e := winReadVaultBackupFile(path, vaultBackupMaxTotal*2)
	if e != nil || !bytes.Equal(raw, archive) {
		t.Fatal("archive reread", e)
	}
	parent := t.TempDir()
	dest := filepath.Join(parent, "vault-restored")
	if e := restoreVaultBackup(raw, []byte("synthetic-wrong-passphrase-2026"), dest); e == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if _, e := os.Lstat(dest); e == nil {
		t.Fatal("destination written before authentication")
	}
	tampered := bytes.Clone(raw)
	tampered[len(tampered)-1] ^= 1
	if e := restoreVaultBackup(tampered, winBackupPassword, dest); e == nil {
		t.Fatal("tampered archive accepted")
	}
	if e := restoreVaultBackup(raw, winBackupPassword, dest); e != nil {
		t.Fatal(e)
	}
	back, e := collectVaultBackup(dest) // also proves every restored ACL is private
	if e != nil || len(back) != len(files) {
		t.Fatal("restored copy", e)
	}
	for name, data := range files {
		if !bytes.Equal(back[name], data) {
			t.Fatal("restored content differs", name)
		}
	}
	if e := restoreVaultBackup(raw, winBackupPassword, dest); e == nil {
		t.Fatal("existing destination replaced")
	}
	again, e := collectVaultBackup(root)
	if e != nil || len(again) != len(files) {
		t.Fatal("source vault touched", e)
	}
}

func TestWindowsVaultBackupRefusesUnsafeSources(t *testing.T) {
	// Hard link: refused, never skipped.
	root := winPrivateVaultTree(t)
	if e := os.Link(filepath.Join(root, "identity.vault"), filepath.Join(filepath.Dir(root), "outside-link")); e != nil {
		t.Fatal(e)
	}
	if _, e := collectVaultBackup(root); e == nil {
		t.Fatal("hard-linked file accepted")
	}
	// A file opened to Everyone: refused.
	root = winPrivateVaultTree(t)
	weak := filepath.Join(root, "documents", "0123456789abcdef.qvd")
	if b, e := exec.Command("icacls", weak, "/grant", "*S-1-1-0:(R)").CombinedOutput(); e != nil {
		t.Fatal("ACL setup", e, string(b))
	}
	if _, e := collectVaultBackup(root); e == nil {
		t.Fatal("broad file ACL accepted")
	}
	// Inheritable queue directory: refused (a restore could not reproduce it).
	root = winPrivateVaultTree(t)
	if e := winCreateDirectoryMode(filepath.Join(root, "queue"), 2); e != nil {
		t.Fatal(e)
	}
	if _, e := collectVaultBackup(root); e == nil {
		t.Fatal("inheritable directory accepted")
	}
	// Junction inside the vault: refused.
	root = winPrivateVaultTree(t)
	other := filepath.Join(t.TempDir(), "elsewhere")
	if e := winCreatePrivateDirectory(other); e != nil {
		t.Fatal(e)
	}
	junction := filepath.Join(root, "junction")
	if b, e := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", junction, other).CombinedOutput(); e != nil {
		t.Fatal("junction setup", e, string(b))
	}
	defer os.Remove(junction)
	if _, e := collectVaultBackup(root); e == nil {
		t.Fatal("junction accepted")
	}
	// Archive written into a non-private directory: refused.
	files, e := collectVaultBackup(winPrivateVaultTree(t))
	if e != nil {
		t.Fatal(e)
	}
	archive, e := sealVaultBackup(files, winBackupPassword)
	if e != nil {
		t.Fatal(e)
	}
	if e := writeVaultBackupFile(filepath.Join(t.TempDir(), "coffre.qvbackup"), archive); e == nil {
		t.Fatal("archive written into a non-private directory")
	}
}
