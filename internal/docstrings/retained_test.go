// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// liveHeap returns the bytes of the heap that a collection leaves.
func liveHeap() uint64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

// TestFunctionsOf_Boundary_KeepsNoText: a comparison keeps the functions of a file once for each path that holds it, so what it keeps of
// one version must not grow with the text: the text a function is compared by is held as a digest, and its name is a copy of its own.
func TestFunctionsOf_Boundary_KeepsNoText(t *testing.T) {
	const paths, parameters, bound = 32, 100_000, 4 << 20
	source := []byte("def f(" + strings.Repeat("a, ", parameters) + "b):\n    return 1\n")
	kept := make([][]functionVersion, paths)
	before := liveHeap()
	for i := range kept {
		functions, err := functionsOf(fmt.Sprintf("p%d.py", i), source)
		if err != nil || len(functions) != 1 || functions[0].name != "f" {
			t.Fatalf("path %d: %v, %d functions, want f", i, err, len(functions))
		}
		kept[i] = functions
	}
	after := liveHeap()
	runtime.KeepAlive(kept)
	runtime.KeepAlive(source)
	if after > before+bound {
		t.Errorf("%d versions of a file of %d bytes keep %d bytes, more than %d", paths, len(source), after-before, bound)
	}
}
