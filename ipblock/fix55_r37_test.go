package main

import "testing"

// r37: allow 交错排队，占比 ≤25%，两侧都不丢不重。
func TestInterleaveTasksAllowShare(t *testing.T) {
	mk := func(kind byte, n int) []queryTask {
		out := make([]queryTask, n)
		for i := range out {
			out[i] = queryTask{Kind: kind, Domain: string(rune('a' + i%26))}
		}
		return out
	}
	for _, tc := range []struct{ a, b int }{{0, 0}, {1, 0}, {0, 5}, {4, 12}, {6000, 148000}, {10, 3}, {3, 100}} {
		got := interleaveTasks(mk('a', tc.a), mk('b', tc.b))
		if len(got) != tc.a+tc.b {
			t.Fatalf("a=%d b=%d len=%d", tc.a, tc.b, len(got))
		}
		na, nb := 0, 0
		for i, task := range got {
			if task.Kind == 'a' {
				na++
			} else {
				nb++
			}
			// 满 4 个任务起，allow 前缀占比恒 ≤25%（block 未耗尽时）
			if i+1 >= 4 && nb < tc.b && na*4 > i+1 {
				t.Fatalf("a=%d b=%d prefix %d allow=%d share>25%%", tc.a, tc.b, i+1, na)
			}
		}
		if na != tc.a || nb != tc.b {
			t.Fatalf("a=%d b=%d got a=%d b=%d", tc.a, tc.b, na, nb)
		}
	}
	// 顺序：B B B A B B B A
	got := interleaveTasks(mk('a', 2), mk('b', 6))
	want := "bbbabbb" + "a"
	for i, task := range got {
		if task.Kind != want[i] {
			t.Fatalf("order[%d]=%c want %c (%v)", i, task.Kind, want[i], got)
		}
	}
}
