//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Linux file-system side of the vault backup. The Windows side (private ACLs,
// native passphrase windows) is wired separately; nothing here relaxes a
// permission: the source must already be private, and the restore creates
// only 0700 directories and 0600 files in a directory that did not exist.

// collectVaultBackup reads a private vault directory. Any link, special file,
// non-private file or hard-linked file is a refusal, never silently skipped.
func collectVaultBackup(root string) (map[string][]byte, error) {
	if e := checkPortableDirectory(root); e != nil {
		return nil, e
	}
	files := map[string][]byte{}
	total := 0
	var walk func(dir, rel string, depth int) error
	walk = func(dir, rel string, depth int) error {
		if depth > vaultBackupMaxDepth {
			return vaultBackupRefusal
		}
		entries, e := os.ReadDir(dir)
		if e != nil {
			return e
		}
		for _, ent := range entries {
			name := ent.Name()
			if rel != "" {
				name = rel + "/" + ent.Name()
			}
			full := filepath.Join(dir, ent.Name())
			info, e := os.Lstat(full)
			if e != nil {
				return e
			}
			switch {
			case info.IsDir():
				if checkPortableDirectory(full) != nil {
					return vaultBackupRefusal
				}
				if e := walk(full, name, depth+1); e != nil {
					return e
				}
			case info.Mode().IsRegular():
				if !privatePortableFile(info) || !validVaultBackupName(name) || len(files) >= vaultBackupMaxFiles {
					return vaultBackupRefusal
				}
				f, e := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
				if e != nil {
					return e
				}
				data, e := io.ReadAll(io.LimitReader(f, vaultBackupMaxTotal+1))
				f.Close()
				if e != nil {
					return e
				}
				total += len(data)
				if total > vaultBackupMaxTotal {
					return vaultBackupRefusal
				}
				files[name] = data
			default:
				return vaultBackupRefusal
			}
		}
		return nil
	}
	if e := walk(root, "", 1); e != nil {
		return nil, e
	}
	return files, checkVaultBackupFiles(files)
}

// writeVaultBackupFile writes the archive as a new private file (never overwrites).
func writeVaultBackupFile(path string, archive []byte) error {
	if e := checkPortableDirectory(filepath.Dir(path)); e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if e != nil {
		return e
	}
	if _, e = f.Write(archive); e == nil {
		e = f.Sync()
	}
	if c := f.Close(); e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	return syncPortableDirectory(filepath.Dir(path))
}

// restoreVaultBackup authenticates the archive, then rebuilds it in a new
// staging directory beside dest, re-reads every file against its SHA-256 and
// only then renames the staging directory to dest. dest must not exist. On
// failure the staging directory is left as is (nothing is deleted).
func restoreVaultBackup(archive, password []byte, dest string) error {
	files, e := openVaultBackup(archive, password)
	if e != nil {
		return e
	}
	parent := filepath.Dir(dest)
	if e := checkPortableDirectory(parent); e != nil {
		return e
	}
	if _, e := os.Lstat(dest); !errors.Is(e, os.ErrNotExist) {
		return errors.New("restore destination already exists")
	}
	tag := make([]byte, 8)
	if _, e := rand.Read(tag); e != nil {
		return e
	}
	stage := dest + ".restauration-" + hex.EncodeToString(tag)
	if e := os.Mkdir(stage, 0o700); e != nil {
		return e
	}
	for name, data := range files {
		full := filepath.Join(stage, filepath.FromSlash(name))
		if !strings.HasPrefix(full, stage+string(os.PathSeparator)) {
			return vaultBackupRefusal
		}
		if e := mkdirPrivateAll(stage, filepath.Dir(full)); e != nil {
			return e
		}
		f, e := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if e != nil {
			return e
		}
		if _, e = f.Write(data); e == nil {
			e = f.Sync()
		}
		if c := f.Close(); e == nil {
			e = c
		}
		if e != nil {
			return e
		}
	}
	back, e := collectVaultBackup(stage)
	if e != nil {
		return e
	}
	if len(back) != len(files) {
		return vaultBackupRefusal
	}
	for name, data := range files {
		if !bytes.Equal(back[name], data) {
			return vaultBackupRefusal
		}
	}
	if e := os.Rename(stage, dest); e != nil {
		return e
	}
	return syncPortableDirectory(parent)
}

func mkdirPrivateAll(stage, dir string) error {
	if dir == stage {
		return nil
	}
	if e := mkdirPrivateAll(stage, filepath.Dir(dir)); e != nil {
		return e
	}
	if e := os.Mkdir(dir, 0o700); e != nil && !errors.Is(e, os.ErrExist) {
		return e
	}
	return checkPortableDirectory(dir)
}
