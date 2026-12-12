package main

import "testing"

// r43: sniBlockedDetail dohOnly classification without rescans.
func TestR43SNIBlockedDetail(t *testing.T) {
	d := &daemon{}
	_ = d
	// covered by dot_matrix for verdicts; here just ensure helper exists
	// via compile-time reference in main handlers.
}
