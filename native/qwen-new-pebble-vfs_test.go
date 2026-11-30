package pebble

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/cockroachdb/pebble/vfs"
)

type qwenNewVFSEvent struct {
	Seq               uint64 `json:"seq"`
	Op                string `json:"op"`
	Path              string `json:"path,omitempty"`
	OldPath           string `json:"old_path,omitempty"`
	Handle            uint64 `json:"handle,omitempty"`
	OfferedBytes      int    `json:"offered_bytes,omitempty"`
	WrittenBytes      int    `json:"written_bytes,omitempty"`
	PrefixHex         string `json:"prefix_hex,omitempty"`
	InvalidWriteCount bool   `json:"invalid_write_count,omitempty"`
	Error             string `json:"error,omitempty"`
	ErrorKind         string `json:"error_kind,omitempty"`
}

type qwenNewVFSRecorder struct {
	base       vfs.FS
	mu         sync.Mutex
	events     []qwenNewVFSEvent
	nextHandle uint64
}

func qwenNewVFSPath(name string) string {
	return filepath.ToSlash(filepath.Clean(name))
}

func qwenNewVFSError(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func qwenNewVFSErrorKind(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, os.ErrNotExist):
		return "not_exist"
	case errors.Is(err, os.ErrPermission):
		return "permission"
	default:
		return "other"
	}
}

func (r *qwenNewVFSRecorder) record(event qwenNewVFSEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	event.Seq = uint64(len(r.events) + 1)
	r.events = append(r.events, event)
}

func (r *qwenNewVFSRecorder) wrap(file vfs.File, name string, directory bool) vfs.File {
	if file == nil {
		return nil
	}
	r.mu.Lock()
	r.nextHandle++
	handle := r.nextHandle
	r.mu.Unlock()
	return &qwenNewVFSFile{File: file, recorder: r, name: name, handle: handle, directory: directory}
}

func (r *qwenNewVFSRecorder) Snapshot() []qwenNewVFSEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]qwenNewVFSEvent(nil), r.events...)
}

func (r *qwenNewVFSRecorder) Create(name string) (vfs.File, error) {
	file, err := r.base.Create(name)
	wrapped := r.wrap(file, name, false)
	event := qwenNewVFSEvent{Op: "create", Path: qwenNewVFSPath(name), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)}
	if wrapped != nil {
		event.Handle = wrapped.(*qwenNewVFSFile).handle
	}
	r.record(event)
	return wrapped, err
}

func (r *qwenNewVFSRecorder) Open(name string, opts ...vfs.OpenOption) (vfs.File, error) {
	file, err := r.base.Open(name, opts...)
	wrapped := r.wrap(file, name, false)
	event := qwenNewVFSEvent{Op: "open", Path: qwenNewVFSPath(name), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)}
	if wrapped != nil {
		event.Handle = wrapped.(*qwenNewVFSFile).handle
	}
	r.record(event)
	return wrapped, err
}

func (r *qwenNewVFSRecorder) OpenDir(name string) (vfs.File, error) {
	file, err := r.base.OpenDir(name)
	wrapped := r.wrap(file, name, true)
	event := qwenNewVFSEvent{Op: "open_dir", Path: qwenNewVFSPath(name), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)}
	if wrapped != nil {
		event.Handle = wrapped.(*qwenNewVFSFile).handle
	}
	r.record(event)
	return wrapped, err
}

func (r *qwenNewVFSRecorder) Link(oldname, newname string) error {
	err := r.base.Link(oldname, newname)
	r.record(qwenNewVFSEvent{Op: "link", OldPath: qwenNewVFSPath(oldname), Path: qwenNewVFSPath(newname), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return err
}

func (r *qwenNewVFSRecorder) Remove(name string) error {
	err := r.base.Remove(name)
	r.record(qwenNewVFSEvent{Op: "remove", Path: qwenNewVFSPath(name), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return err
}

func (r *qwenNewVFSRecorder) RemoveAll(name string) error {
	err := r.base.RemoveAll(name)
	r.record(qwenNewVFSEvent{Op: "remove_all", Path: qwenNewVFSPath(name), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return err
}

func (r *qwenNewVFSRecorder) Rename(oldname, newname string) error {
	err := r.base.Rename(oldname, newname)
	r.record(qwenNewVFSEvent{Op: "rename", OldPath: qwenNewVFSPath(oldname), Path: qwenNewVFSPath(newname), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return err
}

func (r *qwenNewVFSRecorder) ReuseForWrite(oldname, newname string) (vfs.File, error) {
	file, err := r.base.ReuseForWrite(oldname, newname)
	wrapped := r.wrap(file, newname, false)
	event := qwenNewVFSEvent{Op: "reuse_for_write", OldPath: qwenNewVFSPath(oldname), Path: qwenNewVFSPath(newname), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)}
	if wrapped != nil {
		event.Handle = wrapped.(*qwenNewVFSFile).handle
	}
	r.record(event)
	return wrapped, err
}

func (r *qwenNewVFSRecorder) MkdirAll(dir string, perm os.FileMode) error {
	err := r.base.MkdirAll(dir, perm)
	r.record(qwenNewVFSEvent{Op: "mkdir_all", Path: qwenNewVFSPath(dir), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return err
}

func (r *qwenNewVFSRecorder) Lock(name string) (io.Closer, error) {
	closer, err := r.base.Lock(name)
	r.record(qwenNewVFSEvent{Op: "lock", Path: qwenNewVFSPath(name), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return closer, err
}

func (r *qwenNewVFSRecorder) List(dir string) ([]string, error) {
	names, err := r.base.List(dir)
	r.record(qwenNewVFSEvent{Op: "list", Path: qwenNewVFSPath(dir), Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return names, err
}

func (r *qwenNewVFSRecorder) Stat(name string) (os.FileInfo, error) {
	return r.base.Stat(name)
}

func (r *qwenNewVFSRecorder) PathBase(path string) string { return r.base.PathBase(path) }
func (r *qwenNewVFSRecorder) PathJoin(elem ...string) string {
	return r.base.PathJoin(elem...)
}
func (r *qwenNewVFSRecorder) PathDir(path string) string { return r.base.PathDir(path) }
func (r *qwenNewVFSRecorder) GetDiskUsage(path string) (vfs.DiskUsage, error) {
	return r.base.GetDiskUsage(path)
}

type qwenNewVFSFile struct {
	vfs.File
	recorder  *qwenNewVFSRecorder
	name      string
	handle    uint64
	directory bool
}

func (f *qwenNewVFSFile) Close() error {
	err := f.File.Close()
	f.recorder.record(qwenNewVFSEvent{Op: "close", Path: qwenNewVFSPath(f.name), Handle: f.handle, Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return err
}

func (f *qwenNewVFSFile) Sync() error {
	err := f.File.Sync()
	f.recorder.record(qwenNewVFSEvent{Op: "sync", Path: qwenNewVFSPath(f.name), Handle: f.handle, Error: qwenNewVFSError(err), ErrorKind: qwenNewVFSErrorKind(err)})
	return err
}

func (f *qwenNewVFSFile) Write(data []byte) (int, error) {
	offered := append([]byte(nil), data...)
	n, err := f.File.Write(data)
	event := qwenNewVFSEvent{
		Op:           "write",
		Path:         qwenNewVFSPath(f.name),
		Handle:       f.handle,
		OfferedBytes: len(data),
		WrittenBytes: n,
		Error:        qwenNewVFSError(err),
	}
	if n >= 0 && n <= len(data) {
		event.PrefixHex = hex.EncodeToString(offered[:n])
	} else {
		event.InvalidWriteCount = true
		event.Error = "invalid write count: " + event.Error
	}
	f.recorder.record(event)
	return n, err
}

func TestQwenNewVFSRecorderCapturesPartialWrite(t *testing.T) {
	recorder := &qwenNewVFSRecorder{base: qwenNewTornWriteFS{FS: vfs.NewMem()}}
	file, err := recorder.Create("OPTIONS-000001")
	if err != nil {
		t.Fatal(err)
	}
	n, err := file.Write([]byte("comparer=leveldb.BytewiseComparator"))
	if n != len("comparer=") || !errors.Is(err, syscall.EIO) {
		t.Fatalf("unexpected write result: %d %v", n, err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	events := recorder.Snapshot()
	if len(events) != 4 {
		t.Fatalf("expected four events, got %d", len(events))
	}
	for index, event := range events {
		if event.Seq != uint64(index+1) {
			t.Fatalf("nonsequential event: %+v", event)
		}
	}
	write := events[1]
	if write.Op != "write" || write.OfferedBytes != len("comparer=leveldb.BytewiseComparator") || write.WrittenBytes != len("comparer=") || write.PrefixHex != hex.EncodeToString([]byte("comparer=")) || write.InvalidWriteCount || write.Error != "input/output error" {
		t.Fatalf("incorrect partial-write observation: %+v", write)
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []qwenNewVFSEvent
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded[1] != write {
		t.Fatalf("JSON round trip changed observation: %+v", decoded[1])
	}
}

type qwenNewMutatingFile struct{ vfs.File }

func (qwenNewMutatingFile) Write(data []byte) (int, error) {
	for index := range data {
		data[index] = 0xff
	}
	return len(data), nil
}

type qwenNewMutatingFS struct{ vfs.FS }

func (qwenNewMutatingFS) Create(name string) (vfs.File, error) {
	file, err := vfs.NewMem().Create(name)
	if err == nil {
		file = qwenNewMutatingFile{File: file}
	}
	return file, err
}

func TestQwenNewVFSRecorderPreservesOfferedWriteBytes(t *testing.T) {
	recorder := &qwenNewVFSRecorder{base: qwenNewMutatingFS{}}
	file, err := recorder.Create("db")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	input := []byte("original")
	if n, err := file.Write(input); n != len(input) || err != nil {
		t.Fatalf("unexpected write result: %d %v", n, err)
	}
	if got := recorder.Snapshot()[1].PrefixHex; got != hex.EncodeToString([]byte("original")) {
		t.Fatalf("recorded modified buffer instead of offered bytes: %s", got)
	}
}

func TestQwenNewVFSRecorderCapturesNamespaceAndDirectorySync(t *testing.T) {
	memory := vfs.NewMem()
	recorder := &qwenNewVFSRecorder{base: memory}
	if err := recorder.MkdirAll("db", 0o755); err != nil {
		t.Fatal(err)
	}
	file, err := recorder.Create("db/temporary")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("value")); err != nil {
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Rename("db/temporary", "db/CURRENT"); err != nil {
		t.Fatal(err)
	}
	directory, err := recorder.OpenDir("db")
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := directory.Close(); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Remove("db/CURRENT"); err != nil {
		t.Fatal(err)
	}
	if names, err := recorder.List("db"); err != nil || len(names) != 0 {
		t.Fatalf("unexpected final listing: %v %v", names, err)
	}
	events := recorder.Snapshot()
	want := []string{"mkdir_all", "create", "write", "sync", "close", "rename", "open_dir", "sync", "close", "remove", "list"}
	if len(events) != len(want) {
		t.Fatalf("expected %d events, got %d", len(want), len(events))
	}
	for index, operation := range want {
		if events[index].Op != operation {
			t.Fatalf("event %d: got %s, want %s", index, events[index].Op, operation)
		}
	}
	if events[5].OldPath != "db/temporary" || events[5].Path != "db/CURRENT" {
		t.Fatalf("incorrect rename paths: %+v", events[5])
	}
	if events[7].Handle == file.(*qwenNewVFSFile).handle {
		t.Fatal("directory and regular file handles must differ")
	}
}

type qwenNewFdFile struct{ vfs.File }

func (qwenNewFdFile) Fd() uintptr { return 0 }

type qwenNewFdFS struct{ vfs.FS }

func (fs qwenNewFdFS) Create(name string) (vfs.File, error) {
	file, err := fs.FS.Create(name)
	if err == nil {
		file = qwenNewFdFile{File: file}
	}
	return file, err
}

func TestQwenNewVFSRecorderHidesOptionalFd(t *testing.T) {
	base := qwenNewFdFS{FS: vfs.NewMem()}
	recorder := &qwenNewVFSRecorder{base: base}
	file, err := recorder.Create("db")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, ok := file.(interface{ Fd() uintptr }); ok {
		t.Fatal("recorded file exposes optional Fd")
	}
	if _, ok := file.(interface{ SyncTo(error) error }); ok {
		t.Fatal("recorded file exposes unexpected SyncTo")
	}
}

type qwenNewInvalidCountFile struct{ vfs.File }

func (qwenNewInvalidCountFile) Write([]byte) (int, error) {
	return len(make([]byte, 0)) + 1<<30, syscall.EIO
}

type qwenNewInvalidCountFS struct{ vfs.FS }

func (qwenNewInvalidCountFS) Create(name string) (vfs.File, error) {
	file, err := vfs.NewMem().Create(name)
	if err == nil {
		file = qwenNewInvalidCountFile{File: file}
	}
	return file, err
}

func TestQwenNewVFSRecorderFailsClosedOnInvalidWriteCount(t *testing.T) {
	recorder := &qwenNewVFSRecorder{base: qwenNewInvalidCountFS{}}
	file, err := recorder.Create("db")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.Write([]byte("abc")); err == nil {
		t.Fatal("expected injected error")
	}
	write := recorder.Snapshot()[1]
	if !write.InvalidWriteCount || write.PrefixHex != "" || write.Error != "invalid write count: input/output error" {
		t.Fatalf("invalid write count was not marked: %+v", write)
	}
}

func TestQwenNewVFSRecorderConcurrentEventsAreUnique(t *testing.T) {
	recorder := &qwenNewVFSRecorder{base: vfs.NewMem()}
	const writers = 8
	const perWriter = 10
	var wait sync.WaitGroup
	for writer := 0; writer < writers; writer++ {
		wait.Add(1)
		go func(writer int) {
			defer wait.Done()
			name := fmt.Sprintf("db-%d", writer)
			file, err := recorder.Create(name)
			if err != nil {
				t.Error(err)
				return
			}
			defer file.Close()
			for index := 0; index < perWriter; index++ {
				if _, err := file.Write([]byte("x")); err != nil {
					t.Error(err)
				}
			}
			if err := file.Sync(); err != nil {
				t.Error(err)
			}
		}(writer)
	}
	wait.Wait()
	events := recorder.Snapshot()
	if len(events) != writers*(perWriter+3) {
		t.Fatalf("unexpected event count: %d", len(events))
	}
	writes := 0
	for index, event := range events {
		if event.Seq != uint64(index+1) {
			t.Fatalf("duplicate or skipped sequence at %d: %+v", index, event)
		}
		if event.Op == "write" {
			writes++
		}
	}
	if writes != writers*perWriter {
		t.Fatalf("lost writes: got %d, want %d", writes, writers*perWriter)
	}
}
