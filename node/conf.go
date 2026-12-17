package node

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ConfFileName is the configuration file read from the base data directory (or -conf).
const ConfFileName = "veinium.conf"

// DefaultBaseDir is the directory holding the per-network data directories and veinium.conf:
// %APPDATA%\Veinium on Windows, ~/Library/Application Support/Veinium on macOS, ~/.veinium elsewhere.
func DefaultBaseDir() string { return filepath.Dir(DefaultDataDir("mainnet")) }

// DefaultConfPath returns <base dir>/veinium.conf.
func DefaultConfPath() string { return filepath.Join(DefaultBaseDir(), ConfFileName) }

// confSection maps a network name to its Bitcoin-style conf section name.
func confSection(network string) string {
	switch network {
	case "mainnet", "main", "":
		return "main"
	case "testnet", "test":
		return "test"
	}
	return network
}

// ParseConf reads a Bitcoin-style configuration file: "key=value" lines (a bare "key" means key=1), '#' comments,
// and optional [main] / [test] / [regtest] sections whose settings only apply to that network. It returns the
// settings for network in file order, top-level settings first. A missing file is not an error (nil, nil).
func ParseConf(path, network string) ([][2]string, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	want := confSection(network)
	var top, sect [][2]string
	cur := ""
	sc := bufio.NewScanner(f)
	for ln := 1; sc.Scan(); ln++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("%s:%d: bad section header", path, ln)
			}
			cur = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k, v = strings.TrimSpace(strings.TrimLeft(k, "-")), strings.TrimSpace(v)
		if !ok {
			v = "1"
		}
		if k == "" {
			return nil, fmt.Errorf("%s:%d: empty key", path, ln)
		}
		// "test.port=1" style prefix also selects a network.
		if net, key, ok := strings.Cut(k, "."); ok {
			if net == want {
				sect = append(sect, [2]string{key, v})
			}
			continue
		}
		switch cur {
		case "":
			top = append(top, [2]string{k, v})
		case want:
			sect = append(sect, [2]string{k, v})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return append(top, sect...), nil
}

// ConfArgs returns the settings of ParseConf as "-key=value" command-line arguments. A daemon prepends them to its
// own arguments so explicit flags (parsed later) override the file.
func ConfArgs(path, network string) ([]string, error) {
	kv, err := ParseConf(path, network)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(kv))
	for _, p := range kv {
		out = append(out, "-"+p[0]+"="+p[1])
	}
	return out, nil
}
