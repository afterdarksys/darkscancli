package builtin

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestEvaluation is a regression corpus. Both positive controls use EICAR.
func TestEvaluation(t *testing.T) {
	var cases []struct{ Name, Data, Verdict string }
	data, err := os.ReadFile("testdata/evaluation.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	e := New()
	var tp, fp, tn, fn, correct int
	for _, tc := range cases {
		r, err := e.ScanReader(context.Background(), strings.NewReader(tc.Data), tc.Name)
		if err != nil {
			t.Fatal(err)
		}
		positive := tc.Verdict == "detected"
		switch {
		case positive && r.Infected:
			tp++
		case positive:
			fn++
		case r.Infected:
			fp++
		default:
			tn++
		}
		got := "clean"
		if r.Infected {
			got = "detected"
		} else if len(r.Threats) > 0 {
			got = "advisory"
		}
		if got != tc.Verdict {
			t.Errorf("%s: got %s, want %s", tc.Name, got, tc.Verdict)
		} else {
			correct++
		}
	}
	if tp+fn == 0 || fp+tn == 0 {
		t.Fatal("both classes required")
	}
	t.Logf("synthetic verdict accuracy %d/%d, detection TP=%d FP=%d TN=%d FN=%d recall=%.3f false-positive rate=%.3f", correct, len(cases), tp, fp, tn, fn, float64(tp)/float64(tp+fn), float64(fp)/float64(fp+tn))
}
func BenchmarkBuiltin(b *testing.B) {
	e := New()
	for name, size := range map[string]int{"4KiB": 4096, "1MiB": 1 << 20} {
		b.Run(name, func(b *testing.B) {
			data := bytes.Repeat([]byte("ordinary input. "), size/16)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				r, err := e.ScanReader(context.Background(), bytes.NewReader(data), "input")
				if err != nil || r.Infected {
					b.Fatal(err)
				}
			}
		})
	}
}
