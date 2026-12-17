package walletui

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// SatPerVNM is the number of satoshis in one VNM.
const SatPerVNM = 100_000_000

// MaxSupplySat is the hard cap (21,024,000 VNM): no amount can exceed it.
const MaxSupplySat = 21_024_000 * SatPerVNM

var errAmount = errors.New("invalid amount")

// ParseAmount parses a user-typed VNM amount ("12.5", "12,5", "0.00000001", "1 000.25") into satoshis without
// floating point. It refuses negatives, more than 8 decimals and anything above the supply cap.
func ParseAmount(s string) (int64, error) {
	s = strings.TrimSpace(s)
	s = strings.NewReplacer(" ", "", "\u00a0", "", "\u202f", "", "_", "").Replace(s)
	s = strings.ReplaceAll(s, ",", ".")
	if s == "" || strings.Count(s, ".") > 1 {
		return 0, errAmount
	}
	ip, fp, _ := strings.Cut(s, ".")
	if ip == "" && fp == "" {
		return 0, errAmount
	}
	if ip == "" {
		ip = "0"
	}
	if len(fp) > 8 {
		return 0, fmt.Errorf("%w: at most 8 decimals", errAmount)
	}
	for _, part := range []string{ip, fp} {
		for _, r := range part {
			if r < '0' || r > '9' {
				return 0, errAmount
			}
		}
	}
	if len(ip) > 9 {
		return 0, fmt.Errorf("%w: above the supply cap", errAmount)
	}
	whole, err := strconv.ParseInt(ip, 10, 64)
	if err != nil {
		return 0, errAmount
	}
	frac := int64(0)
	if fp != "" {
		f, err := strconv.ParseInt((fp + "00000000")[:8], 10, 64)
		if err != nil {
			return 0, errAmount
		}
		frac = f
	}
	sat := whole*SatPerVNM + frac
	if sat > MaxSupplySat {
		return 0, fmt.Errorf("%w: above the supply cap", errAmount)
	}
	return sat, nil
}

// FormatSat formats satoshis as a VNM decimal with 8 decimals ("-0.00002260").
func FormatSat(sat int64) string {
	sign := ""
	if sat < 0 {
		sign, sat = "-", -sat
	}
	return fmt.Sprintf("%s%d.%08d", sign, sat/SatPerVNM, sat%SatPerVNM)
}

// numToSat converts a JSON number (VNM, as veiniumd prints it) into satoshis exactly.
func numToSat(v any) int64 {
	var s string
	switch x := v.(type) {
	case json.Number:
		s = x.String()
	case string:
		s = x
	case float64:
		s = strconv.FormatFloat(x, 'f', 8, 64)
	default:
		return 0
	}
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	if strings.ContainsAny(s, "eE") {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0
		}
		s = strconv.FormatFloat(f, 'f', 8, 64)
	}
	sat, err := ParseAmount(s)
	if err != nil {
		return 0
	}
	if neg {
		return -sat
	}
	return sat
}

// amountParam is the JSON value sent to veiniumd for an amount in satoshis (exact decimal, no float rounding).
func amountParam(sat int64) json.Number { return json.Number(FormatSat(sat)) }
