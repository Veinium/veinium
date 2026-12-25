package main

import (
	"math"
	"testing"

	"github.com/Veinium/veinium/core/types"
)

func TestParseRatesAndAlgos(t *testing.T) {
	r, err := ParseRates("sha256d=1e18, RandomX=2e9,equihash144=5")
	if err != nil || r[types.AlgoSHA256D] != 1e18 || r[types.AlgoRandomX] != 2e9 || r[types.AlgoEquihash144] != 5 {
		t.Fatal(r, err)
	}
	for _, bad := range []string{"sha3=1", "x11", "x11=-1", "x11=abc"} {
		if _, err := ParseRates(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	m, err := ParseAlgos("all")
	if err != nil || *m != types.AllAlgos {
		t.Fatal(m, err)
	}
	if m, _ := ParseAlgos("x11,groestl"); m.Count() != 2 {
		t.Fatal(m)
	}
	if m, _ := ParseAlgos(""); m != nil {
		t.Fatal("default must be nil")
	}
	// A rate for an algo the network does not enable is an error, not silently ignored.
	if _, err := Run(Config{Rates: r, Hours: 1}); err == nil {
		t.Fatal("randomx rate accepted on a network where it is disabled")
	}
}

// Launch with all eight algos (each at very different hashrates, all starting at their pow limit). As with three
// algos, the launch envelope caps the coins of the initial difficulty ramp; once LWMA has caught up, blocks follow
// the 60 s schedule, every algo gets a fair share, and the emission per minute matches the three-algo launch.
func TestLaunchEightAlgos(t *testing.T) {
	rates, err := ParseRates("sha256d=1e18,scrypt=1e15,kawpow=1e10,x11=1e15,groestl=1e12,equihash200=1e9,equihash144=1e7,randomx=1e9")
	if err != nil {
		t.Fatal(err)
	}
	all, _ := ParseAlgos("sha256d,scrypt,kawpow,x11,groestl,equihash200,equihash144,randomx")
	const hours = 24
	run := func(r [types.NumAlgos]float64, algos *types.AlgoMask) *Result {
		res, err := Run(Config{Network: "mainnet", Rates: r, Algos: algos, Hours: hours, Seed: 7, FastStart: true, Envelope: true})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	r8 := run(rates, all)
	var r3 [types.NumAlgos]float64
	copy(r3[:3], rates[:3])
	m3, _ := ParseAlgos("sha256d,scrypt,kawpow")
	three := run(r3, m3)
	if r8.Enabled.Count() != 8 || three.Enabled.Count() != 3 || len(r8.Marks) != 4 {
		t.Fatal("setup")
	}
	var r5 [types.NumAlgos]float64
	copy(r5[:5], rates[:5])
	five := run(r5, nil) // the mainnet launch set
	if five.Enabled.Count() != 5 {
		t.Fatalf("mainnet launch set %v", five.Enabled.Names())
	}
	for _, r := range []*Result{five, r8} {
		if d := math.Abs(r.Coins-three.Coins) / three.Coins; d > 0.08 {
			t.Fatalf("%d algos: 24 h emission %.0f VNM vs %.0f with 3", r.Enabled.Count(), r.Coins, three.Coins)
		}
	}
	// Steady state (6 h -> 24 h): 60 s blocks.
	steady := float64(r8.Marks[3].Blocks - r8.Marks[2].Blocks)
	if d := math.Abs(steady-1080) / 1080; d > 0.10 {
		t.Fatalf("8 algos: %0.f blocks between 6 h and 24 h, schedule 1080", steady)
	}
	for _, a := range r8.Enabled.List() {
		share := float64(r8.PerAlgo[a]) / float64(r8.Blocks)
		if share < 0.125/2.5 || share > 0.125*2.5 {
			t.Fatalf("%s share %.3f far from 1/8", types.AlgoName(a), share)
		}
	}
	// Envelope: the first 10 minutes pay the same coins; over 24 h the emission stays within 8 %.
	if d := math.Abs(r8.Marks[0].Coins-three.Marks[0].Coins) / three.Marks[0].Coins; d > 0.05 {
		t.Fatalf("first 10 min: 8 algos %.0f VNM, 3 algos %.0f VNM", r8.Marks[0].Coins, three.Marks[0].Coins)
	}
	if d := math.Abs(r8.Coins-three.Coins) / three.Coins; d > 0.08 {
		t.Fatalf("24 h emission: 8 algos %.0f VNM, 3 algos %.0f VNM", r8.Coins, three.Coins)
	}
	// Development fund (SPEC §6.1): 3 % of every subsidy (floor per block), so 2.9..3 % of the total.
	for _, r := range []*Result{three, five, r8} {
		if share := r.Fund / r.Coins; share > 0.03 || share < 0.0299 {
			t.Fatalf("%d algos: fund %.2f of %.2f VNM (%.4f)", r.Enabled.Count(), r.Fund, r.Coins, share)
		}
	}
	t.Logf("24 h: 8 algos %d blocks %.0f VNM %v; 5 algos %d blocks %.0f VNM (fund %.2f); 3 algos %d blocks %.0f VNM",
		r8.Blocks, r8.Coins, r8.PerAlgo, five.Blocks, five.Coins, five.Fund, three.Blocks, three.Coins)
}

// Launch with all thirteen algos (the 2026-12-16 set added): the same properties as with eight.
func TestLaunchAllAlgos(t *testing.T) {
	rates, err := ParseRates("sha256d=1e18,scrypt=1e15,kawpow=1e10,x11=1e15,groestl=1e12,equihash200=1e9,equihash144=1e7," +
		"randomx=1e9,sha512256d=1e16,skein=1e13,qubit=1e13,odocrypt=1e12,firopow=1e10")
	if err != nil {
		t.Fatal(err)
	}
	all, _ := ParseAlgos("all")
	res, err := Run(Config{Network: "mainnet", Rates: rates, Algos: all, Hours: 24, Seed: 7, FastStart: true, Envelope: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Enabled.Count() != types.NumAlgos || types.NumAlgos != 13 {
		t.Fatalf("enabled %d", res.Enabled.Count())
	}
	steady := float64(res.Marks[3].Blocks - res.Marks[2].Blocks)
	if d := math.Abs(steady-1080) / 1080; d > 0.10 {
		t.Fatalf("13 algos: %.0f blocks between 6 h and 24 h, schedule 1080", steady)
	}
	k := 1 / float64(types.NumAlgos)
	for _, a := range res.Enabled.List() {
		if share := float64(res.PerAlgo[a]) / float64(res.Blocks); share < k/2.5 || share > k*2.5 {
			t.Fatalf("%s share %.3f far from 1/13", types.AlgoName(a), share)
		}
	}
	t.Logf("24 h: 13 algos %d blocks %.0f VNM %v", res.Blocks, res.Coins, res.PerAlgo)
}
