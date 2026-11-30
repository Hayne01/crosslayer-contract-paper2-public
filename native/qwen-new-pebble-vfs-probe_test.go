package pebble

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/cockroachdb/pebble/vfs"
)

type qwenNewVFSObservation struct {
	OpenError     string            `json:"open_error,omitempty"`
	ReadError     string            `json:"read_error,omitempty"`
	CloseError    string            `json:"close_error,omitempty"`
	Values        map[string]string `json:"values"`
	Namespace     map[string]string `json:"namespace_sha256,omitempty"`
	NamespaceHash string            `json:"namespace_hash,omitempty"`
}

type qwenNewVFSProbeResult struct {
	Schema        string                  `json:"schema"`
	Root          string                  `json:"root"`
	WorkloadError string                  `json:"workload_error,omitempty"`
	TraceEvents   int                     `json:"trace_events"`
	Observations  []qwenNewVFSObservation `json:"observations"`
}

func qwenNewVFSScan(root string) qwenNewVFSObservation {
	observation := qwenNewVFSObservation{}
	db, err := Open(root, &Options{FS: vfs.Default})
	if err != nil {
		observation.OpenError = err.Error()
	} else {
		observation.Values = make(map[string]string)
		iterator := db.NewIter(nil)
		if iterator == nil {
			observation.ReadError = "nil iterator"
		} else {
			for valid := iterator.First(); valid; valid = iterator.Next() {
				if err := iterator.Error(); err != nil {
					observation.ReadError = err.Error()
					break
				}
				observation.Values[string(iterator.Key())] = string(iterator.Value())
			}
			if err := iterator.Error(); err != nil && observation.ReadError == "" {
				observation.ReadError = err.Error()
			}
			if err := iterator.Close(); err != nil && observation.ReadError == "" {
				observation.ReadError = err.Error()
			}
		}
		if err := db.Close(); err != nil {
			observation.CloseError = err.Error()
		}
	}
	namespace, err := qwenNewManifest(root)
	if err != nil {
		observation.ReadError = err.Error()
	} else {
		observation.Namespace = namespace
		observation.NamespaceHash = qwenNewManifestHash(namespace)
	}
	return observation
}

func TestQwenNewPebbleVFSProbe(t *testing.T) {
	root := os.Getenv("QWEN_NEW_PEBBLE_VFS_ROOT")
	tracePath := os.Getenv("QWEN_NEW_PEBBLE_VFS_TRACE")
	resultPath := os.Getenv("QWEN_NEW_PEBBLE_VFS_RESULT")
	if root == "" || tracePath == "" || resultPath == "" {
		t.Fatal("root, trace, and result paths are required")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	recorder := &qwenNewVFSRecorder{base: vfs.Default}
	result := qwenNewVFSProbeResult{Schema: "crosslayer-pebble-vfs-probe-v1", Root: root}
	workloadError := func(err error) {
		if err != nil && result.WorkloadError == "" {
			result.WorkloadError = err.Error()
		}
	}
	scanOnly := os.Getenv("QWEN_NEW_PEBBLE_VFS_SCAN_ONLY") == "1"
	if !scanOnly {
		db, err := Open(root, &Options{FS: recorder})
		workloadError(err)
		if err == nil {
			batch := db.NewBatch()
			for index := 0; index < 128; index++ {
				key := []byte(fmt.Sprintf("key-%06d", index))
				value := []byte(fmt.Sprintf("value-%06d", index))
				workloadError(batch.Set(key, value, nil))
			}
			workloadError(batch.Commit(Sync))
			workloadError(batch.Close())
			workloadError(db.Flush())
			workloadError(db.Compact([]byte("key-000000"), []byte("key-999999")))
			workloadError(db.Close())
		}
	}
	trace := struct {
		Schema string            `json:"schema"`
		Root   string            `json:"root"`
		Events []qwenNewVFSEvent `json:"events"`
	}{Schema: "crosslayer-pebble-vfs-trace-v1", Root: root, Events: recorder.Snapshot()}
	data, err := json.MarshalIndent(trace, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tracePath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	result.TraceEvents = len(trace.Events)
	result.Observations = []qwenNewVFSObservation{qwenNewVFSScan(root), qwenNewVFSScan(root)}
	data, err = json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resultPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
