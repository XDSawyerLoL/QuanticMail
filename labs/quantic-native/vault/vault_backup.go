package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// Hub v1, criterion 5: encrypted backup of a whole vault directory.
//
// The vault files are copied byte for byte (they stay encrypted by the vault
// itself); the backup adds one more layer, sealed with a separate backup
// passphrase: PBKDF2-HMAC-SHA256 (same fixed parameters as the software vault)
// then AES-256-GCM over the whole manifest, with the magic as associated data.
// Nothing is written to disk before the archive is fully authenticated.
const vaultBackupMagic = "QV-HUB-VAULT-BACKUP-V1\x00"
const (
	vaultBackupMaxFiles     = 256
	vaultBackupMaxTotal     = 64 << 20
	vaultBackupMaxNameBytes = 255
	vaultBackupMaxDepth     = 8
)

var vaultBackupRefusal = errors.New("vault backup refused")

type vaultBackupFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Data   []byte `json:"data"`
}
type vaultBackupPayload struct {
	Version int               `json:"version"`
	Files   []vaultBackupFile `json:"files"`
}

// validVaultBackupName accepts only short relative paths with "/" separators,
// without traversal, drive letters, alternate streams or control characters.
func validVaultBackupName(name string) bool {
	if name == "" || len(name) > vaultBackupMaxNameBytes || strings.HasPrefix(name, "/") {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) > vaultBackupMaxDepth {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return false
		}
		for _, r := range p {
			if r < 0x20 || r == 0x7f || strings.ContainsRune(`\:*?"<>|`, r) {
				return false
			}
		}
	}
	return true
}

func checkVaultBackupFiles(files map[string][]byte) error {
	if len(files) == 0 || len(files) > vaultBackupMaxFiles {
		return vaultBackupRefusal
	}
	total := 0
	folded := map[string]bool{}
	for name, data := range files {
		if !validVaultBackupName(name) {
			return vaultBackupRefusal
		}
		// Windows file names are case-insensitive: two names differing only by
		// case would overwrite each other on restore.
		key := strings.ToLower(name)
		if folded[key] {
			return vaultBackupRefusal
		}
		folded[key] = true
		total += len(data)
		if total > vaultBackupMaxTotal {
			return vaultBackupRefusal
		}
	}
	// A name may not be both a file and a directory ("a" and "a/b").
	for key := range folded {
		for i := 0; i < len(key); i++ {
			if key[i] == '/' && folded[key[:i]] {
				return vaultBackupRefusal
			}
		}
	}
	return nil
}

// sealVaultBackup builds the encrypted archive from an in-memory file set.
func sealVaultBackup(files map[string][]byte, password []byte) ([]byte, error) {
	if !validPortablePassword(password) {
		return nil, vaultBackupRefusal
	}
	if e := checkVaultBackupFiles(files); e != nil {
		return nil, e
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	p := vaultBackupPayload{Version: 1}
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		p.Files = append(p.Files, vaultBackupFile{Name: n, SHA256: hex.EncodeToString(sum[:]), Data: files[n]})
	}
	plain, e := json.Marshal(p)
	if e != nil {
		return nil, e
	}
	defer clear(plain)
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	if _, e := rand.Read(salt); e != nil {
		return nil, e
	}
	if _, e := rand.Read(nonce); e != nil {
		return nil, e
	}
	aead, e := portableAEAD(password, salt)
	if e != nil {
		return nil, e
	}
	out := make([]byte, 0, len(vaultBackupMagic)+len(salt)+len(nonce)+len(plain)+aead.Overhead())
	out = append(out, vaultBackupMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	return aead.Seal(out, nonce, plain, []byte(vaultBackupMagic)), nil
}

// openVaultBackup authenticates the whole archive, then checks every entry
// (names, limits, per-file SHA-256) before returning anything.
func openVaultBackup(raw, password []byte) (map[string][]byte, error) {
	head := len(vaultBackupMagic) + 16 + 12
	if !validPortablePassword(password) || len(raw) < head+16 || len(raw) > vaultBackupMaxTotal*2+(1<<20) ||
		!bytes.Equal(raw[:len(vaultBackupMagic)], []byte(vaultBackupMagic)) {
		return nil, vaultBackupRefusal
	}
	salt := raw[len(vaultBackupMagic) : len(vaultBackupMagic)+16]
	nonce := raw[len(vaultBackupMagic)+16 : head]
	aead, e := portableAEAD(password, salt)
	if e != nil {
		return nil, vaultBackupRefusal
	}
	plain, e := aead.Open(nil, nonce, raw[head:], []byte(vaultBackupMagic))
	if e != nil {
		return nil, vaultBackupRefusal
	}
	defer clear(plain)
	var p vaultBackupPayload
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || dec.More() || p.Version != 1 {
		return nil, vaultBackupRefusal
	}
	files := map[string][]byte{}
	for _, f := range p.Files {
		if _, dup := files[f.Name]; dup {
			return nil, vaultBackupRefusal
		}
		sum := sha256.Sum256(f.Data)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return nil, vaultBackupRefusal
		}
		files[f.Name] = f.Data
	}
	if e := checkVaultBackupFiles(files); e != nil {
		return nil, e
	}
	return files, nil
}
