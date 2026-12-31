package main

import "testing"

func TestIsTextParam(t *testing.T) {
	for _, c := range []struct {
		method string
		i      int
		want   bool
	}{
		{"encryptwallet", 0, true},
		{"walletpassphrase", 0, true},
		{"walletpassphrase", 1, false}, // the timeout stays a number
		{"walletpassphrasechange", 0, true},
		{"walletpassphrasechange", 1, true},
		{"getblockhash", 0, false},
		{"sendtoaddress", 1, false},
	} {
		if got := isTextParam(c.method, c.i); got != c.want {
			t.Errorf("isTextParam(%q, %d) = %v, want %v", c.method, c.i, got, c.want)
		}
	}
}
