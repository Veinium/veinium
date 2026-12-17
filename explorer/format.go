package explorer

import (
	"fmt"
	"html/template"
	"math"
	"strconv"
	"strings"
	"time"
)

// FormatVNMPlain formats satoshis as a plain decimal with 8 places ("21024000.00000000").
func FormatVNMPlain(sat int64) string {
	neg := sat < 0
	if neg {
		sat = -sat
	}
	s := fmt.Sprintf("%d.%08d", sat/CoinUnit, sat%CoinUnit)
	if neg {
		return "-" + s
	}
	return s
}

// FormatVNM formats satoshis with 8 decimals (exact; used in JSON).
func FormatVNM(sat int64) string { return FormatVNMPlain(sat) }

// prettyVNM formats satoshis for humans: thousands separators, trailing zeros trimmed (min 2 decimals).
func prettyVNM(sat int64) string {
	s := FormatVNMPlain(sat)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	ip, fp, _ := strings.Cut(s, ".")
	fp = strings.TrimRight(fp, "0")
	for len(fp) < 2 {
		fp += "0"
	}
	out := groupDigits(ip) + "." + fp
	if neg {
		return "-" + out
	}
	return out
}

func groupDigits(s string) string {
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func fmtInt(v any) string {
	switch x := v.(type) {
	case int:
		return fmtInt(int64(x))
	case int64:
		if x < 0 {
			return "-" + groupDigits(strconv.FormatInt(-x, 10))
		}
		return groupDigits(strconv.FormatInt(x, 10))
	case uint32:
		return groupDigits(strconv.FormatUint(uint64(x), 10))
	case uint64:
		return groupDigits(strconv.FormatUint(x, 10))
	}
	return fmt.Sprint(v)
}

func siFormat(v float64, unit string) string {
	if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return "0 " + unit
	}
	prefixes := []string{"", "k", "M", "G", "T", "P", "E", "Z"}
	i := 0
	for v >= 1000 && i < len(prefixes)-1 {
		v /= 1000
		i++
	}
	if v >= 100 {
		return fmt.Sprintf("%.0f %s%s", v, prefixes[i], unit)
	}
	return fmt.Sprintf("%.2f %s%s", v, prefixes[i], unit)
}

func fmtDiff(d float64) string {
	if d <= 0 {
		return "0"
	}
	if d < 1 {
		return strconv.FormatFloat(d, 'g', 4, 64)
	}
	return strings.TrimSpace(siFormat(d, ""))
}

func shortHash(h string) string {
	if len(h) <= 20 {
		return h
	}
	return h[:10] + "…" + h[len(h)-8:]
}

func utcTime(t int64) string {
	if t <= 0 {
		return "—"
	}
	return time.Unix(t, 0).UTC().Format("2006-01-02 15:04:05 UTC")
}

func ago(t int64) string {
	if t <= 0 {
		return "—"
	}
	d := time.Since(time.Unix(t, 0))
	switch {
	case d < 0:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d d ago", int(d.Hours()/24))
}

// algoClass maps an algo name to a fixed CSS class (never echoes untrusted input).
func algoClass(a string) string {
	switch a {
	case "sha256d", "scrypt", "kawpow", "x11", "groestl", "equihash200", "equihash144", "randomx",
		"sha512256d", "skein", "qubit", "odocrypt", "firopow":
		return "algo-" + a
	}
	return "algo-unknown"
}

var funcMap = template.FuncMap{
	"vnm":       prettyVNM,
	"vnmexact":  FormatVNMPlain,
	"num":       fmtInt,
	"hashrate":  func(v float64) string { return siFormat(v, "H/s") },
	"diff":      fmtDiff,
	"short":     shortHash,
	"utc":       utcTime,
	"ago":       ago,
	"algoclass": algoClass,
	"pct":       func(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) },
	"mult":      func(v float64) string { return "×" + strconv.FormatFloat(v, 'f', 2, 64) },
	"barw": func(v float64) string { // width class bucket 0..100 step 2 (CSP: no inline styles)
		if v < 0 || math.IsNaN(v) {
			v = 0
		}
		if v > 100 {
			v = 100
		}
		return "w" + strconv.Itoa(int(math.Round(v/2))*2)
	},
	"add":     func(a, b int) int { return a + b },
	"sub64":   func(a, b int64) int64 { return a - b },
	"add64":   func(a, b int64) int64 { return a + b },
	"mul1000": func(v float64) float64 { return v * 1000 },
	"pos":     func(v int64) bool { return v > 0 },
	"neg":     func(v int64) int64 { return -v },
	"family":  familyOf,
	"isfinal": func(h int64, lf *FinalRef) bool { return lf != nil && h <= lf.Height },
	"upper":   strings.ToUpper,
	"pages": func(cur, total int) []int {
		var out []int
		for p := max(1, cur-3); p <= min(total, cur+3); p++ {
			out = append(out, p)
		}
		return out
	},
}
