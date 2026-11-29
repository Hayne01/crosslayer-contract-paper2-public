package pebble

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"

	"github.com/cockroachdb/pebble/vfs"
)

type qwenNewTornWriteFS struct {
	vfs.FS
}

func (fs qwenNewTornWriteFS) Create(name string) (vfs.File, error) {
	file, err := fs.FS.Create(name)
	if err != nil {
		return nil, err
	}
	return qwenNewTornWriteFile{File: file}, nil
}

type qwenNewTornWriteFile struct {
	vfs.File
}

func (f qwenNewTornWriteFile) Write(b []byte) (int, error) {
	key := []byte("comparer=")
	if i := bytes.Index(b, key); i >= 0 {
		n, _ := f.File.Write(b[:i+len(key)])
		return n, syscall.EIO
	}
	return f.File.Write(b)
}

type qwenNewResult struct {
	Expected           string            `json:"expected"`
	Injected           bool              `json:"injected"`
	FirstOpenError     string            `json:"first_open_error"`
	ReopenError        string            `json:"reopen_error"`
	Value              string            `json:"value"`
	WorkDir            string            `json:"work_dir"`
	BeforeInjection    map[string]string `json:"before_injection_sha256"`
	AfterInjection     map[string]string `json:"after_injection_sha256"`
	AfterReopen        map[string]string `json:"after_reopen_sha256"`
	GoldenManifestHash string            `json:"golden_manifest_sha256"`
}

func qwenNewCopyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !entry.Type().IsRegular() {
			return os.Symlink(entry.Name(), target)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

func qwenNewManifest(root string) (map[string]string, error) {
	files := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			files[filepath.ToSlash(rel)] = "non-regular:" + entry.Type().String()
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		hash := sha256.New()
		if _, err := io.Copy(hash, file); err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = hex.EncodeToString(hash.Sum(nil))
		return nil
	})
	return files, err
}

func qwenNewManifestHash(files map[string]string) string {
	keys := make([]string, 0, len(files))
	for key := range files {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	for _, key := range keys {
		builder.WriteString(key)
		builder.WriteByte(0)
		builder.WriteString(files[key])
		builder.WriteByte(0)
	}
	sum := sha256.Sum256([]byte(builder.String()))
	return hex.EncodeToString(sum[:])
}

func qwenNewCreateDB(root string) error {
	db, err := Open(root, &Options{FS: vfs.Default})
	if err != nil {
		return err
	}
	if err := db.Set([]byte("key"), []byte("value"), Sync); err != nil {
		_ = db.Close()
		return err
	}
	return db.Close()
}

func TestQwenNewOptionsCrash(t *testing.T) {
	golden := os.Getenv("QWEN_NEW_PEBBLE_GOLDEN")
	if golden == "" {
		t.Fatal("QWEN_NEW_PEBBLE_GOLDEN is required")
	}
	workRoot := os.Getenv("QWEN_NEW_PEBBLE_WORK_ROOT")
	if workRoot == "" {
		t.Fatal("QWEN_NEW_PEBBLE_WORK_ROOT is required")
	}
	if err := os.MkdirAll(workRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	work, err := os.MkdirTemp(workRoot, "run-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(golden, "CURRENT")); os.IsNotExist(err) {
		if err := qwenNewCreateDB(golden); err != nil {
			t.Fatalf("create golden database: %v", err)
		}
	}
	if err := qwenNewCopyDir(golden, work); err != nil {
		t.Fatalf("copy golden database: %v", err)
	}
	before, err := qwenNewManifest(work)
	if err != nil {
		t.Fatal(err)
	}
	result := qwenNewResult{
		Expected:           os.Getenv("QWEN_NEW_PEBBLE_EXPECT_REOPEN"),
		Injected:           os.Getenv("QWEN_NEW_PEBBLE_INJECT") != "0",
		WorkDir:            work,
		BeforeInjection:    before,
		GoldenManifestHash: qwenNewManifestHash(before),
	}
	if result.Injected {
		db, err := Open(work, &Options{FS: qwenNewTornWriteFS{FS: vfs.Default}})
		if db != nil {
			_ = db.Close()
			t.Fatal("torn OPTIONS write unexpectedly opened the database")
		}
		if err == nil {
			t.Fatal("torn OPTIONS write unexpectedly returned nil error")
		}
		result.FirstOpenError = err.Error()
	} else {
		db, err := Open(work, &Options{FS: vfs.Default})
		if err != nil {
			t.Fatalf("uninjected open failed: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	result.AfterInjection, err = qwenNewManifest(work)
	if err != nil {
		t.Fatal(err)
	}
	db, err := Open(work, &Options{FS: vfs.Default})
	if err != nil {
		result.ReopenError = err.Error()
	} else {
		value, closer, err := db.Get([]byte("key"))
		if err != nil {
			_ = db.Close()
			t.Fatalf("read acknowledged key after reopen: %v", err)
		}
		result.Value = string(value)
		if err := closer.Close(); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	result.AfterReopen, err = qwenNewManifest(work)
	if err != nil {
		t.Fatal(err)
	}
	if output := os.Getenv("QWEN_NEW_PEBBLE_RESULT"); output != "" {
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(output, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	switch result.Expected {
	case "failure":
		if result.ReopenError == "" {
			t.Fatal("expected pre-fix reopen failure")
		}
	case "success":
		if result.ReopenError != "" || result.Value != "value" {
			t.Fatalf("expected post-fix successful reopen with value, got error=%q value=%q", result.ReopenError, result.Value)
		}
	default:
		t.Fatalf("invalid QWEN_NEW_PEBBLE_EXPECT_REOPEN=%q", result.Expected)
	}
}
