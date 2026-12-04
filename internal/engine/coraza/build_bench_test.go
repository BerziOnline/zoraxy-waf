package coraza

import (
	"runtime"
	"testing"
)

// Cost of building the engine (CRS parsed and compiled), the work a save
// avoids when it changes nothing the engine is built from.
func BenchmarkBuildEngine(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		e, err := NewWithPlugins([]int{1}, 5, nil)
		if err != nil {
			b.Fatal(err)
		}
		e.Close()
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	b.ReportMetric(float64(m.HeapInuse)/(1<<20), "heap-MiB")
}
