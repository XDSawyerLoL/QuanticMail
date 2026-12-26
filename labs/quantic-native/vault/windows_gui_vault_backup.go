//go:build windows && cgo && pqopenssl

package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Hub v1, criterion 5: the commands the Hub's Settings page calls to back up
// and restore a vault. Every path check, the privacy check of the vault and
// the format check of the archive run BEFORE any dialog. The backup
// passphrase is typed only in the native Windows credential dialog hosted by
// this process (never in PowerShell, a terminal, an argument or the
// environment), twice for a backup. Encryption, ACL and fingerprint checks of
// the vault are the ones of vault_backup*.go, unchanged.

const vaultBackupExtension = ".qvbackup"

func winGUIVaultBackupPathsDisjoint(a, b string) bool {
	la, lb := strings.ToLower(a), strings.ToLower(b)
	if la == lb {
		return false
	}
	return !strings.HasPrefix(la, lb+`\`) && !strings.HasPrefix(lb, la+`\`)
}

// winGUIVaultBackupArchiveName builds a new archive name; never reused.
func winGUIVaultBackupArchiveName(now time.Time) string {
	return "coffre-" + now.UTC().Format("20060102-150405") + vaultBackupExtension
}

// winPrepareVaultBackup checks both paths and reads the private vault.
// No dialog, no write.
func winPrepareVaultBackup(vaultDir, backupDir string) (map[string][]byte, error) {
	if _, _, e := winPathParts(vaultDir); e != nil {
		return nil, vaultBackupRefusal
	}
	if _, _, e := winPathParts(backupDir); e != nil {
		return nil, vaultBackupRefusal
	}
	if !winGUIVaultBackupPathsDisjoint(vaultDir, backupDir) {
		return nil, vaultBackupRefusal
	}
	return collectVaultBackup(vaultDir)
}

// winWriteVaultBackupTo seals the files and writes a NEW archive in backupDir,
// creating backupDir as a private directory if it does not exist yet.
func winWriteVaultBackupTo(files map[string][]byte, password []byte, backupDir string, now time.Time) (string, error) {
	archive, e := sealVaultBackup(files, password)
	if e != nil {
		return "", e
	}
	defer clear(archive)
	if _, e := os.Lstat(backupDir); os.IsNotExist(e) {
		if e := winCreatePrivateDirectory(backupDir); e != nil {
			return "", e
		}
	} else if e != nil {
		return "", vaultBackupRefusal
	}
	path := filepath.Join(backupDir, winGUIVaultBackupArchiveName(now))
	if e := writeVaultBackupFile(path, archive); e != nil {
		return "", e
	}
	return path, nil
}

// winReadVaultBackupArchive reads an archive the person chose (it may come
// from a USB key, so it is not required to be private: it is authenticated
// later by the passphrase). Only a regular, non-link file of bounded size
// starting with the backup magic is accepted.
func winReadVaultBackupArchive(path string) ([]byte, error) {
	if _, _, e := winPathParts(path); e != nil || !strings.HasSuffix(strings.ToLower(path), vaultBackupExtension) {
		return nil, vaultBackupRefusal
	}
	max := int64(vaultBackupMaxTotal*2 + (1 << 20))
	s, e := os.Lstat(path)
	if e != nil || !s.Mode().IsRegular() || s.Size() > max || s.Size() < int64(len(vaultBackupMagic)+44) {
		return nil, vaultBackupRefusal
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, vaultBackupRefusal
	}
	defer f.Close()
	if s2, e := f.Stat(); e != nil || !os.SameFile(s, s2) {
		return nil, vaultBackupRefusal
	}
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(raw)) != s.Size() || !bytes.HasPrefix(raw, []byte(vaultBackupMagic)) {
		clear(raw)
		return nil, vaultBackupRefusal
	}
	return raw, nil
}

// winPrepareVaultRestore checks the archive and the destination. No dialog.
func winPrepareVaultRestore(archivePath, dest string) ([]byte, error) {
	if _, _, e := winPathParts(dest); e != nil || !winGUIVaultBackupPathsDisjoint(archivePath, dest) {
		return nil, vaultBackupRefusal
	}
	if _, e := os.Lstat(dest); !os.IsNotExist(e) {
		return nil, vaultBackupRefusal // never restore over anything
	}
	if s, e := os.Lstat(filepath.Dir(dest)); e != nil || !s.IsDir() {
		return nil, vaultBackupRefusal
	}
	return winReadVaultBackupArchive(archivePath)
}

func winGUIVaultBackupCLI(args []string) error {
	if len(args) != 4 {
		return portableRefusal
	}
	switch args[1] {
	case "--gui-vault-backup":
		files, e := winPrepareVaultBackup(args[2], args[3])
		if e != nil {
			return e
		}
		defer func() {
			for _, b := range files {
				clear(b)
			}
		}()
		if !winGUIApprove("Creer une sauvegarde chiffree de ce coffre ? Elle sera protegee par une phrase de sauvegarde distincte (20 caracteres minimum). Sans cette phrase, la sauvegarde est irrecuperable.") {
			return portableRefusal
		}
		pw, e := winGUIPassphrase("Choisir la phrase de sauvegarde (20 caracteres minimum, distincte des phrases du coffre).", true)
		if e != nil {
			return e
		}
		defer clear(pw)
		again, e := winGUIPassphrase("Confirmer la phrase de sauvegarde.", true)
		if e != nil {
			return e
		}
		defer clear(again)
		if len(pw) != len(again) || subtle.ConstantTimeCompare(pw, again) != 1 || !validPortablePassword(pw) {
			return vaultBackupRefusal
		}
		path, e := winWriteVaultBackupTo(files, pw, args[3], time.Now())
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Status string `json:"status"`
			Path   string `json:"path"`
			Files  int    `json:"files"`
		}{Status: "vault-backup-written", Path: path, Files: len(files)})
	case "--gui-vault-restore":
		raw, e := winPrepareVaultRestore(args[2], args[3])
		if e != nil {
			return e
		}
		defer clear(raw)
		if !winGUIApprove("Restaurer cette sauvegarde dans un dossier NEUF ? Le coffre en service n'est pas touche.") {
			return portableRefusal
		}
		pw, e := winGUIPassphrase("Phrase de sauvegarde de cette archive.", true)
		if e != nil {
			return e
		}
		defer clear(pw)
		if e := restoreVaultBackup(raw, pw, args[3]); e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Status string `json:"status"`
			Dir    string `json:"dir"`
		}{Status: "vault-restored-to-new-directory", Dir: args[3]})
	}
	return portableRefusal
}
