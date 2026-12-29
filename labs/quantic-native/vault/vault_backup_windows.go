//go:build windows && cgo && pqopenssl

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

// Windows file-system side of the vault backup (Hub v1, criterion 5).
// Same rules as the Linux side, with the vault's own NTFS primitives:
// every directory must carry the vault's private DACL (owner + SYSTEM,
// protected, non-inheritable), every file must be a private, single-link,
// non-reparse regular file. Nothing here relaxes an ACL: a directory or file
// that is not private is a refusal, never silently skipped. Inheritable
// "queue" directories are refused too, so a restore (which only creates
// private directories) is always faithful to what was read.

// winLockVaultBackupDirectory pins the whole path and checks that dir itself
// carries the private, non-inheritable vault DACL.
func winLockVaultBackupDirectory(dir string) ([]syscall.Handle, error) {
	return winLockDirectoryMode(dir, 1)
}

func winReadVaultBackupFile(path string, max int64) ([]byte, error) {
	f, hs, e := winOpenPrivateMode(path, 0)
	if e != nil {
		return nil, e
	}
	defer winClose(hs)
	defer f.Close()
	s, e := f.Stat()
	if e != nil || !s.Mode().IsRegular() || s.Size() > max {
		return nil, vaultBackupRefusal
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max || int64(len(b)) != s.Size() {
		clear(b)
		return nil, vaultBackupRefusal
	}
	return b, nil
}

// collectVaultBackup reads a private vault directory on NTFS.
func collectVaultBackup(root string) (map[string][]byte, error) {
	files := map[string][]byte{}
	var total int64
	var walk func(dir, rel string, depth int) error
	walk = func(dir, rel string, depth int) error {
		if depth > vaultBackupMaxDepth {
			return vaultBackupRefusal
		}
		hs, e := winLockVaultBackupDirectory(dir)
		if e != nil {
			return e
		}
		defer winClose(hs)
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
			case info.Mode()&(os.ModeSymlink|os.ModeIrregular|os.ModeDevice|os.ModeNamedPipe) != 0:
				return vaultBackupRefusal
			case info.IsDir():
				if e := walk(full, name, depth+1); e != nil {
					return e
				}
			case info.Mode().IsRegular():
				if !validVaultBackupName(name) || len(files) >= vaultBackupMaxFiles {
					return vaultBackupRefusal
				}
				data, e := winReadVaultBackupFile(full, vaultBackupMaxTotal-total)
				if e != nil {
					return e
				}
				total += int64(len(data))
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

func winWriteNewPrivateFile(path string, data []byte) error {
	f, hs, e := winOpenPrivateMode(path, 1) // CREATE_NEW with the private DACL
	if e != nil {
		return e
	}
	defer winClose(hs)
	n, e := f.Write(data)
	if e == nil && n != len(data) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	if c := f.Close(); e == nil {
		e = c
	}
	return e
}

// writeVaultBackupFile writes the archive as a new private file in a private
// directory (never overwrites, never follows a reparse point).
func writeVaultBackupFile(path string, archive []byte) error {
	if len(archive) == 0 {
		return vaultBackupRefusal
	}
	return winWriteNewPrivateFile(path, archive)
}

// restoreVaultBackup authenticates the archive, rebuilds it in a new private
// staging directory beside dest, re-reads every file through the private
// checks, compares it byte for byte, then renames the staging directory to
// dest without ever replacing anything. dest must not exist; on failure the
// staging directory is left as is (nothing is deleted).
func restoreVaultBackup(archive, password []byte, dest string) error {
	files, e := openVaultBackup(archive, password)
	if e != nil {
		return e
	}
	if _, _, e := winPathParts(dest); e != nil {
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
	if e := winCreatePrivateDirectory(stage); e != nil {
		return e
	}
	for name, data := range files {
		full := filepath.Join(stage, filepath.FromSlash(name))
		if !strings.HasPrefix(full, stage+string(os.PathSeparator)) {
			return vaultBackupRefusal
		}
		if e := winMkdirPrivateAll(stage, filepath.Dir(full)); e != nil {
			return e
		}
		if e := winWriteNewPrivateFile(full, data); e != nil {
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
	parent := filepath.Dir(dest)
	hs, e := winLockDirectory(parent, false)
	if e != nil {
		return e
	}
	defer winClose(hs)
	from, e := syscall.UTF16PtrFromString(stage)
	if e != nil {
		return e
	}
	to, e := syscall.UTF16PtrFromString(dest)
	if e != nil {
		return e
	}
	// MoveFile (no MOVEFILE_REPLACE_EXISTING): fails if dest appeared meanwhile.
	if e := syscall.MoveFile(from, to); e != nil {
		return e
	}
	inner, e := winLockVaultBackupDirectory(dest)
	if e != nil {
		return e
	}
	winClose(inner)
	return nil
}

func winMkdirPrivateAll(stage, dir string) error {
	if dir == stage {
		return nil
	}
	if e := winMkdirPrivateAll(stage, filepath.Dir(dir)); e != nil {
		return e
	}
	if _, e := os.Lstat(dir); e == nil {
		hs, e := winLockVaultBackupDirectory(dir)
		if e != nil {
			return e
		}
		winClose(hs)
		return nil
	}
	return winCreatePrivateDirectory(dir)
}
