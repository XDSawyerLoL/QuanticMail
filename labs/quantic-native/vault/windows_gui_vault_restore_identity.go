//go:build windows && cgo && pqopenssl

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Hub v1, criterion 5: restore a backup so that the Hub lists it again.
//
// The private identity registry (windows_gui_registry.go) only lists folders
// named quantic-test-<16 hex> whose profile address carries the same 16 hex.
// This command restores an archive into exactly that folder, under the
// parent the Hub gives (%LOCALAPPDATA%), and ONLY if that folder does not
// exist yet: an identity already present on this PC is never replaced,
// merged or touched, and nothing is written in that case.
//
// Path and archive checks run BEFORE any dialog. The backup passphrase is
// typed only in the native credential dialog. The restore itself is
// restoreVaultBackup, unchanged: archive authenticated before any write,
// private staging folder, byte-for-byte re-read, rename without replacement.
// Encryption, ACL and fingerprint checks of the vault are not changed.

// winPrepareVaultRestoreIdentity checks the parent folder and the archive.
// No dialog, no write.
func winPrepareVaultRestoreIdentity(archivePath, parent string) ([]byte, error) {
	if _, _, e := winPathParts(parent); e != nil || !winGUIVaultBackupPathsDisjoint(archivePath, parent) {
		return nil, vaultBackupRefusal
	}
	s, e := os.Lstat(parent)
	if e != nil || !s.IsDir() || s.Mode()&os.ModeSymlink != 0 {
		return nil, vaultBackupRefusal
	}
	return winReadVaultBackupArchive(archivePath)
}

// restoredIdentityDirName reads the identity profile inside an authenticated
// archive with the same strict rules as the registry and returns the only
// folder name under which the registry will list it.
func restoredIdentityDirName(files map[string][]byte) (string, syntheticProfile, error) {
	var p syntheticProfile
	raw, ok := files[syntheticProfileName]
	if !ok || len(raw) < 1 || len(raw) > 4096 {
		return "", p, vaultBackupRefusal
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e := dec.Decode(&p); e != nil {
		return "", syntheticProfile{}, vaultBackupRefusal
	}
	var extra any
	if e := dec.Decode(&extra); e != io.EOF {
		return "", syntheticProfile{}, vaultBackupRefusal
	}
	if e := validateSyntheticProfile(p); e != nil {
		return "", syntheticProfile{}, vaultBackupRefusal
	}
	i := strings.IndexByte(p.Address, '~')
	if i < 0 || len(p.Address) < i+1+16 {
		return "", syntheticProfile{}, vaultBackupRefusal
	}
	name := "quantic-test-" + p.Address[i+1:i+1+16]
	if !syntheticDirectoryName.MatchString(name) || !vaultAddressMatchesDir(p.Address, name) {
		return "", syntheticProfile{}, vaultBackupRefusal
	}
	return name, p, nil
}

const (
	vaultRestoredAsIdentity     = "vault-restored-as-identity"
	vaultIdentityAlreadyPresent = "vault-identity-already-present"
)

// winRestoreVaultAsIdentity authenticates the archive, finds the registry
// folder name, and restores there only if it does not exist yet.
func winRestoreVaultAsIdentity(raw, password []byte, parent string) (status, dir, address string, err error) {
	files, e := openVaultBackup(raw, password)
	if e != nil {
		return "", "", "", e
	}
	name, p, e := restoredIdentityDirName(files)
	for _, b := range files {
		clear(b)
	}
	if e != nil {
		return "", "", "", e
	}
	dest := filepath.Join(parent, name)
	if _, e := os.Lstat(dest); e == nil {
		// Never replace, merge or touch an identity already on this PC.
		return vaultIdentityAlreadyPresent, dest, p.Address, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return "", "", "", vaultBackupRefusal
	}
	if e := restoreVaultBackup(raw, password, dest); e != nil {
		return "", "", "", e
	}
	// The registry must now list it: same private read as the listing.
	q, e := readSyntheticGUIProfile(dest)
	if e != nil || q.Address != p.Address {
		return "", "", "", vaultBackupRefusal
	}
	return vaultRestoredAsIdentity, dest, p.Address, nil
}

func winGUIVaultRestoreIdentityCLI(args []string) error {
	if len(args) != 4 || args[1] != "--gui-vault-restore-identity" {
		return portableRefusal
	}
	raw, e := winPrepareVaultRestoreIdentity(args[2], args[3])
	if e != nil {
		return e
	}
	defer clear(raw)
	if !winGUIApprove("Restaurer cette sauvegarde comme Quantic ID de ce PC ? Un Quantic ID deja present sur ce PC n'est jamais remplace ni modifie.") {
		return portableRefusal
	}
	pw, e := winGUIPassphrase("Phrase de sauvegarde de cette archive.", true)
	if e != nil {
		return e
	}
	defer clear(pw)
	status, dir, address, e := winRestoreVaultAsIdentity(raw, pw, args[3])
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Status  string `json:"status"`
		Dir     string `json:"dir"`
		Address string `json:"address"`
	}{Status: status, Dir: dir, Address: address})
}
