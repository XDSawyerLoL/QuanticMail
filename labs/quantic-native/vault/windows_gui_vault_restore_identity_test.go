//go:build windows && cgo && pqopenssl

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const winRestoreToken = "0123456789abcdef0123456789abcdef"

func winRestoreProfile(t *testing.T, extra string) []byte {
	t.Helper()
	p := syntheticProfile{Version: 1, LabOnly: true,
		Address:          "valentin~" + winRestoreToken + "@quantic",
		DeviceID:         "d-" + strings.Repeat("ab", 16),
		QuorumPin:        strings.Repeat("1", 64),
		ControllerPublic: b64.EncodeToString(bytes.Repeat([]byte{7}, 32)),
		SigningPin:       strings.Repeat("2", 64),
		EncryptionPin:    strings.Repeat("3", 64),
		KemPin:           strings.Repeat("4", 64),
		DsaPin:           strings.Repeat("5", 64)}
	if e := validateSyntheticProfile(p); e != nil {
		t.Fatal("test profile invalid", e)
	}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	if extra != "" {
		raw = append(raw[:len(raw)-1], []byte(`,"`+extra+`":true}`)...)
	}
	return raw
}

func winRestoreArchive(t *testing.T, files map[string][]byte) string {
	t.Helper()
	archive, e := sealVaultBackup(files, winBackupPassword)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "coffre-20261221-190000.qvbackup")
	if e := os.WriteFile(path, archive, 0o600); e != nil {
		t.Fatal(e)
	}
	return path
}

func winRestoreParent(t *testing.T) string {
	t.Helper()
	parent := filepath.Join(t.TempDir(), "LocalAppData")
	if e := winCreatePrivateDirectory(parent); e != nil {
		t.Fatal(e)
	}
	return parent
}

func winRestoreEntries(t *testing.T, dir string) int {
	t.Helper()
	rows, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	return len(rows)
}

// Every case here must be refused BEFORE any native dialog.
func TestWindowsGUIVaultRestoreIdentityRefusesWithoutDialogs(t *testing.T) {
	parent := winRestoreParent(t)
	good := winRestoreArchive(t, map[string][]byte{
		syntheticProfileName: winRestoreProfile(t, ""),
		"identity.vault":     []byte("synthetic encrypted identity bytes"),
	})
	bad := filepath.Join(t.TempDir(), "pas-une-sauvegarde.qvbackup")
	if e := os.WriteFile(bad, bytes.Repeat([]byte("x"), 4096), 0o600); e != nil {
		t.Fatal(e)
	}
	for _, args := range [][]string{
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity"},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity", good},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity", good, parent, "extra"},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity", good, "LocalAppData"},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity", good, filepath.Join(parent, "absent")},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity", good, parent + `\x\..`},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity", "coffre.qvbackup", parent},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity", bad, parent},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-identity", filepath.Dir(good), filepath.Dir(good)},
		{"Vault-PQ-lab.exe", "--gui-vault-restore-other", good, parent},
	} {
		if winGUIVaultRestoreIdentityCLI(args) == nil {
			t.Fatal("untrusted command accepted", args)
		}
	}
	if n := winRestoreEntries(t, parent); n != 0 {
		t.Fatal("refused command wrote in the parent", n)
	}
}

func TestWindowsGUIVaultRestoreIdentityListsRestoredVault(t *testing.T) {
	parent := winRestoreParent(t)
	files := map[string][]byte{
		syntheticProfileName:             winRestoreProfile(t, ""),
		"identity.vault":                 []byte("synthetic encrypted identity bytes"),
		"documents/0123456789abcdef.qvd": []byte("synthetic encrypted document bytes"),
	}
	path := winRestoreArchive(t, files)

	// Wrong passphrase: nothing written.
	raw, e := winPrepareVaultRestoreIdentity(path, parent)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := winRestoreVaultAsIdentity(raw, []byte("mauvaise-phrase-de-sauvegarde-2026"), parent); e == nil {
		t.Fatal("wrong backup passphrase accepted")
	}
	if n := winRestoreEntries(t, parent); n != 0 {
		t.Fatal("wrong passphrase wrote in the parent", n)
	}

	// Archive without identity profile, or with a profile the registry would
	// refuse: authenticated, but nothing written.
	for _, other := range []map[string][]byte{
		{"identity.vault": []byte("synthetic")},
		{syntheticProfileName: winRestoreProfile(t, "injected"), "identity.vault": []byte("synthetic")},
		{syntheticProfileName: []byte(`{"version":1}`), "identity.vault": []byte("synthetic")},
	} {
		a := winRestoreArchive(t, other)
		r, e := winPrepareVaultRestoreIdentity(a, parent)
		if e != nil {
			t.Fatal(e)
		}
		if _, _, _, e := winRestoreVaultAsIdentity(r, winBackupPassword, parent); e == nil {
			t.Fatal("archive without a valid identity profile restored as identity")
		}
	}
	if n := winRestoreEntries(t, parent); n != 0 {
		t.Fatal("refused archive wrote in the parent", n)
	}

	// Restore: the only folder name the registry lists, then listed.
	status, dir, address, e := winRestoreVaultAsIdentity(raw, winBackupPassword, parent)
	if e != nil {
		t.Fatal(e)
	}
	want := filepath.Join(parent, "quantic-test-"+winRestoreToken[:16])
	if status != vaultRestoredAsIdentity || dir != want || address != "valentin~"+winRestoreToken+"@quantic" {
		t.Fatal("unexpected restore result", status, dir, address)
	}
	back, e := collectVaultBackup(dir)
	if e != nil || len(back) != len(files) {
		t.Fatal("restored copy", e, len(back))
	}
	for name, data := range files {
		if !bytes.Equal(back[name], data) {
			t.Fatal("restored content differs", name)
		}
	}
	listed, e := listSyntheticGUIVaults(parent)
	if e != nil || len(listed) != 1 || listed[0].Address != address || listed[0].Directory != dir {
		t.Fatal("restored identity not listed by the registry", e, listed)
	}
	if n := winRestoreEntries(t, parent); n != 1 {
		t.Fatal("staging folder left beside the restored identity", n)
	}

	// Same identity again: already present, never replaced nor touched.
	if e := winWriteNewPrivateFile(filepath.Join(dir, "marqueur-en-service"), []byte("en service")); e != nil {
		t.Fatal(e)
	}
	before, e := collectVaultBackup(dir)
	if e != nil {
		t.Fatal(e)
	}
	raw2, e := winPrepareVaultRestoreIdentity(path, parent)
	if e != nil {
		t.Fatal(e)
	}
	status, dir2, _, e := winRestoreVaultAsIdentity(raw2, winBackupPassword, parent)
	if e != nil || status != vaultIdentityAlreadyPresent || dir2 != dir {
		t.Fatal("existing identity not reported as present", status, dir2, e)
	}
	after, e := collectVaultBackup(dir)
	if e != nil || len(after) != len(before) {
		t.Fatal("identity in service touched", e)
	}
	for name, data := range before {
		if !bytes.Equal(after[name], data) {
			t.Fatal("identity in service changed", name)
		}
	}
	if n := winRestoreEntries(t, parent); n != 1 {
		t.Fatal("second restore wrote in the parent", n)
	}
}
