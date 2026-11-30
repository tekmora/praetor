package router

import (
	"sync"

	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/tekmora/epitrop/catalog"
)

const maxWindowSnapshotBytes = 64 << 20

// windowSnapshotSchema compiles the producer's embedded schema once per process.
var windowSnapshotSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	return strictjson.CompileSchemaWithFormats("urn:praetor:window-snapshot", catalog.SnapshotSchema())
})

// windowSnapshotDocument counts records in the strict token walk before either decoder
// allocates an array. It keeps the original properties for the subsequent schema check.
func windowSnapshotDocument(data []byte) (any, error) {
	// All v1 containers fit within four levels (e.g. snapshot, records, record, usage_window).
	options := strictjson.Options{
		MaxBytes:        maxWindowSnapshotBytes,
		MaxDepth:        4,
		ExactObjectPath: []string{"records", "", "absent"},
		UseNumber:       true,
		ArrayLimit:      &strictjson.ArrayLimit{Member: "records", MaxItems: catalog.MaxSnapshotRecords},
		Messages: strictjson.Messages{
			Items:     "record count before decode: snapshot has %d records, exceeds %d",
			Duplicate: "duplicate JSON member %q",
		},
	}
	var document any
	if err := strictjson.Decode(data, &document, options); err != nil {
		return nil, err
	}
	return document, nil
}

// normalizeSkippedRecords adapts the RC's nil slice for schema validation. A missing member,
// an empty source list, or any source that did more than skip keeps its original wire shape.
// TestNullRecordsAdapterExpiresWithTheProducer fails once go.mod pins an epitrop release past the one
// that writes null: that is the trigger to remove this adapter when the producer writes [].
func normalizeSkippedRecords(document any, runs []catalog.SourceRun) {
	root, ok := document.(map[string]any)
	if !ok || len(runs) == 0 {
		return
	}
	if records, present := root["records"]; !present || records != nil {
		return
	}
	for i := 0; i < len(runs); i++ { // Each run consumes bytes within maxWindowSnapshotBytes.
		if runs[i].Status != catalog.StatusSkip || runs[i].Count != 0 {
			return
		}
	}
	root["records"] = []any{}
}
