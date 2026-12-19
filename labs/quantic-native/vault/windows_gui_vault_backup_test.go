//go:build windows && cgo && pqopenssl

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every case here must be refused BEFORE any native dialog: a dialog would
// block the CI runner, so a regression shows up as a failure or a timeout.
func TestWindowsGUIVaultBackupCommandsRefuseWithoutDialogs(t *testing.T) {
	vault := winPrivateVaultTree(t)
	base := t.TempDir()
	for _, args := range [][]string{
		{"Vault-PQ-lab.exe", "--gui-vault-backup"},
		{"Vault-PQ-lab.exe", "--gui-vault-backup", vault},
		{"Vault-PQ-lab.exe", "--gui-vault-backup", vault, filepath.Join(base, "b"), "extra"},
		{"Vault-PQ-lab.exe", "--gui-vault-backup", "vault", filepath.Join(base, "b")},
		{"Vault-PQ-lab.exe", "--gui-vault-backup", vault, `sauvegardes`},
		{"Vault-PQ-lab.exe", "--gui-vault-backup", vault, base + `\x\..\b`},
		{"Vault-PQ-lab.exe", "--gui-vault-backup", vault, filepath.Join(vault, "sauvegardes")},
		{"Vault-PQ-lab.exe", "--gui-vault-backup", vault, strings.ToUpper(vault[:1]) + vault[1:]},
		{"Vault-PQ-lab.exe", "--gui-vault-restore"},
		{"Vault-PQ-lab.exe", "--gui-vault-restore", filepath.Join(base, "a.qvbackup")},
		{"Vault-PQ-lab.exe", "--gui-vault-restore", "a.qvbackup", filepath.Join(base, "neuf")},
		{"Vault-PQ-lab.exe", "--gui-vault-unknown", vault, filepath.Join(base, "b")},
	} {
		if winGUIVaultBackupCLI(args) == nil {
			t.Fatal("untrusted command accepted", args)
		}
	}
	// A vault whose ACL is inherited (not private) is refused before any dialog.
	open := filepath.Join(base, "coffre-ouvert")
	if e := os.Mkdir(open, 0o700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(open, "identity.vault"), []byte("synthetic"), 0o600); e != nil {
		t.Fatal(e)
	}
	if _, e := winPrepareVaultBackup(open, filepath.Join(base, "b")); e == nil {
		t.Fatal("non-private vault accepted")
	}
	// Restore: wrong extension, wrong magic, directory, existing or orphan destination.
	bad := filepath.Join(base, "pas-une-sauvegarde.qvbackup")
	if e := os.WriteFile(bad, bytes.Repeat([]byte("x"), 4096), 0o600); e != nil {
		t.Fatal(e)
	}
	wrongExt := filepath.Join(base, "coffre.zip")
	if e := os.WriteFile(wrongExt, append([]byte(vaultBackupMagic), bytes.Repeat([]byte{1}, 4096)...), 0o600); e != nil {
		t.Fatal(e)
	}
	dirArchive := filepath.Join(base, "dossier.qvbackup")
	if e := os.Mkdir(dirArchive, 0o700); e != nil {
		t.Fatal(e)
	}
	for _, c := range [][2]string{
		{bad, filepath.Join(base, "neuf")},
		{wrongExt, filepath.Join(base, "neuf")},
		{dirArchive, filepath.Join(base, "neuf")},
		{bad, vault},
		{bad, filepath.Join(base, "absent", "neuf")},
	} {
		if _, e := winPrepareVaultRestore(c[0], c[1]); e == nil {
			t.Fatal("restore accepted", c)
		}
		if winGUIVaultBackupCLI([]string{"Vault-PQ-lab.exe", "--gui-vault-restore", c[0], c[1]}) == nil {
			t.Fatal("restore command accepted", c)
		}
	}
	if _, e := os.Lstat(filepath.Join(base, "neuf")); e == nil {
		t.Fatal("destination created by a refused restore")
	}
}

func TestWindowsGUIVaultBackupWritesAndRestores(t *testing.T) {
	vault := winPrivateVaultTree(t)
	backups := filepath.Join(t.TempDir(), "sauvegardes")
	files, e := winPrepareVaultBackup(vault, backups)
	if e != nil || len(files) != 2 {
		t.Fatal("prepare", e, len(files))
	}
	if _, e := winWriteVaultBackupTo(files, []byte("trop-courte"), backups, time.Now()); e == nil {
		t.Fatal("short backup passphrase accepted")
	}
	if _, e := os.Lstat(backups); e == nil {
		t.Fatal("backup directory created before the passphrase was accepted")
	}
	now := time.Date(2026, 12, 19, 18, 30, 0, 0, time.UTC)
	path, e := winWriteVaultBackupTo(files, winBackupPassword, backups, now)
	if e != nil {
		t.Fatal(e)
	}
	if filepath.Base(path) != "coffre-20261219-183000.qvbackup" || filepath.Dir(path) != backups {
		t.Fatal("unexpected archive path", path)
	}
	if _, e := winWriteVaultBackupTo(files, winBackupPassword, backups, now); e == nil {
		t.Fatal("existing archive overwritten")
	}
	// The backup directory was created private: a second archive goes there too.
	if _, e := winWriteVaultBackupTo(files, winBackupPassword, backups, now.Add(time.Second)); e != nil {
		t.Fatal("second archive in the private backup directory", e)
	}
	dest := filepath.Join(t.TempDir(), "coffre-restaure")
	raw, e := winPrepareVaultRestore(path, dest)
	if e != nil {
		t.Fatal(e)
	}
	if e := restoreVaultBackup(raw, winBackupPassword, dest); e != nil {
		t.Fatal(e)
	}
	back, e := collectVaultBackup(dest)
	if e != nil || len(back) != len(files) {
		t.Fatal("restored copy", e)
	}
	for name, data := range files {
		if !bytes.Equal(back[name], data) {
			t.Fatal("restored content differs", name)
		}
	}
	if _, e := winPrepareVaultRestore(path, dest); e == nil {
		t.Fatal("restore over an existing directory accepted")
	}
	if again, e := collectVaultBackup(vault); e != nil || len(again) != len(files) {
		t.Fatal("source vault touched", e)
	}
}
