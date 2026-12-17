// Command vein-launchsim simulates the first hours of a Veinium network launch with the real consensus code
// (consensus.NextBits, BlockReward, MaxConsecutive, median-time-past): honest miners with fixed hashrates per algo
// find blocks as Poisson processes; it reports how many blocks and coins are produced versus the 60 s schedule, and the
// development fund share (3 % of each subsidy, SPEC §6.1).
//
// Rates use the registry algo names: -rates sha256d=1e18,scrypt=1e15,kawpow=1e10,x11=1e15,groestl=1e12,
// equihash200=1e9,equihash144=1e7,randomx=1e9,sha512256d=1e16,skein=1e13,qubit=1e13,odocrypt=1e12,firopow=1e10.
// -algos overrides the network's enabled set ("all" or a name list) to simulate a future activation.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	rates := flag.String("rates", "sha256d=1e18,scrypt=1e15,kawpow=1e10", "launch hashrate per algo (H/s), registry names")
	algos := flag.String("algos", "", `enabled algos ("" = the network's set at launch, "all", or a comma list)`)
	network := flag.String("network", "mainnet", "mainnet | testnet | regtest")
	hours := flag.Float64("hours", 24, "simulated duration")
	seed := flag.Int64("seed", 1, "random seed")
	fast := flag.Bool("faststart", true, "FastStartLWMA (mainnet rule)")
	envelope := flag.Bool("envelope", true, "launch emission envelope (mainnet rule)")
	flag.Parse()

	cfg := Config{Network: *network, Hours: *hours, Seed: *seed, FastStart: *fast, Envelope: *envelope}
	var err error
	if cfg.Rates, err = ParseRates(*rates); err != nil {
		fail(err)
	}
	if cfg.Algos, err = ParseAlgos(*algos); err != nil {
		fail(err)
	}
	res, err := Run(cfg)
	if err != nil {
		fail(err)
	}
	for _, m := range res.Marks {
		fmt.Printf("after %6.0f min: %6d blocks (schedule %5.0f), %10.0f VNM (miners %.0f, development fund %.0f)\n",
			m.Seconds/60, m.Blocks, m.Seconds/60, m.Coins, m.Coins-m.Fund, m.Fund)
	}
	fmt.Printf("end: %d blocks, %.0f VNM (schedule %d blocks): miners %.2f VNM, development fund 3 %% %.2f VNM\n",
		res.Blocks, res.Coins, int(*hours*60), res.Coins-res.Fund, res.Fund)
	fmt.Printf("enabled: %v\n", res.Enabled.Names())
	for _, a := range res.Enabled.List() {
		fmt.Printf("  %-12s %6d blocks (%5.1f %%)\n", res.Names[a], res.PerAlgo[a], 100*float64(res.PerAlgo[a])/float64(max(res.Blocks, 1)))
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "vein-launchsim:", err)
	os.Exit(2)
}
