// SPDX-License-Identifier: EUPL-1.2

package contextopt

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestSnapshotAcquisitionLoopBounds guards against walking to the volume
// root with only a path comparison as the termination condition.
func TestSnapshotAcquisitionLoopBounds(t *testing.T) {
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, "snapshot_acquisition_test.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if loop, ok := node.(*ast.ForStmt); ok && loop.Init == nil && loop.Post == nil {
			t.Errorf("%s: condition-only loop", set.Position(loop.Pos()))
		}
		return true
	})
}
