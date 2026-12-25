// Command rpcdoc generates docs/rpc.md from the RPC help table of veiniumd and docs/cli.md from the -h output of
// every program, so the references never drift from the code.
//
//	go run ./tools/rpcdoc              # rewrite docs/rpc.md
//	go run ./tools/rpcdoc -check       # exit 1 if docs/rpc.md is out of date (CI)
//	go run ./tools/rpcdoc -cli         # rebuild the programs and rewrite docs/cli.md
//
// The RPC reference reads node/rpc/methods.go (the handler table and its "// area" comments) and the usage lines of
// node/rpc/methods_more.go with go/parser, so node/rpc itself needs no export for documentation.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/Veinium/veinium/core/types"
)

func main() {
	root := flag.String("root", ".", "repository root")
	out := flag.String("o", "", "output file (default docs/rpc.md, or docs/cli.md with -cli)")
	check := flag.Bool("check", false, "do not write: exit 1 if the output file is out of date")
	cli := flag.Bool("cli", false, "generate the command-line reference (docs/cli.md) instead")
	flag.Parse()

	var (
		doc []byte
		err error
	)
	if *cli {
		if *out == "" {
			*out = filepath.Join(*root, "docs", "cli.md")
		}
		doc, err = cliDoc(*root)
	} else {
		if *out == "" {
			*out = filepath.Join(*root, "docs", "rpc.md")
		}
		doc, err = rpcDoc(*root)
	}
	if err != nil {
		fail(err)
	}
	if *check {
		old, err := os.ReadFile(*out)
		if err != nil {
			fail(err)
		}
		if !bytes.Equal(bytes.ReplaceAll(old, []byte("\r\n"), []byte("\n")), doc) {
			fail(fmt.Errorf("%s is out of date: run go run ./tools/rpcdoc", *out))
		}
		fmt.Println(*out, "is up to date")
		return
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fail(err)
	}
	if err := os.WriteFile(*out, doc, 0o644); err != nil {
		fail(err)
	}
	fmt.Println("wrote", *out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "rpcdoc:", err)
	os.Exit(1)
}

// ---- RPC reference

type method struct {
	name, area string
}

// handlers returns the methods of the methods() table in node/rpc/methods.go, with the area given by the last
// "// area" comment above each entry.
func handlers(path string) ([]method, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	var lit *ast.CompositeLit
	ast.Inspect(f, func(n ast.Node) bool {
		if fd, ok := n.(*ast.FuncDecl); ok && fd.Name.Name == "methods" {
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if cl, ok := n.(*ast.CompositeLit); ok && lit == nil {
					lit = cl
					return false
				}
				return true
			})
			return false
		}
		return true
	})
	if lit == nil {
		return nil, errors.New(path + ": func methods() with a map literal not found")
	}
	var comments []*ast.CommentGroup
	for _, cg := range f.Comments {
		if cg.Pos() > lit.Lbrace && cg.End() < lit.Rbrace {
			comments = append(comments, cg)
		}
	}
	var out []method
	area := "other"
	ci := 0
	for _, e := range lit.Elts {
		for ci < len(comments) && comments[ci].End() < e.Pos() {
			area = strings.TrimSpace(comments[ci].Text())
			ci++
		}
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		bl, ok := kv.Key.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			continue
		}
		name, err := strconv.Unquote(bl.Value)
		if err != nil {
			return nil, err
		}
		out = append(out, method{name: name, area: area})
	}
	return out, nil
}

// usages returns the "usage" map of node/rpc/methods_more.go.
func usages(path string) (map[string]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	found := false
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, s := range gd.Specs {
			vs := s.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if n.Name != "usage" || i >= len(vs.Values) {
					continue
				}
				cl, ok := vs.Values[i].(*ast.CompositeLit)
				if !ok {
					continue
				}
				found = true
				for _, e := range cl.Elts {
					kv := e.(*ast.KeyValueExpr)
					k, err1 := strconv.Unquote(kv.Key.(*ast.BasicLit).Value)
					v, err2 := strconv.Unquote(kv.Value.(*ast.BasicLit).Value)
					if err1 != nil || err2 != nil {
						return nil, fmt.Errorf("%s: usage entry is not a plain string", path)
					}
					m[k] = v
				}
			}
		}
	}
	if !found {
		return nil, errors.New(path + ": var usage not found")
	}
	return m, nil
}

var areaTitles = map[string]string{
	"chain":                  "Blockchain",
	"mining":                 "Mining (direct and merged)",
	"network":                "Network",
	"transactions / mempool": "Raw transactions and mempool",
	"wallet":                 "Wallet",
	"control":                "Control",
}

func mdEscape(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

func rpcDoc(root string) ([]byte, error) {
	ms, err := handlers(filepath.Join(root, "node", "rpc", "methods.go"))
	if err != nil {
		return nil, err
	}
	us, err := usages(filepath.Join(root, "node", "rpc", "methods_more.go"))
	if err != nil {
		return nil, err
	}
	var areas []string
	byArea := map[string][]method{}
	for _, m := range ms {
		if _, ok := byArea[m.area]; !ok {
			areas = append(areas, m.area)
		}
		byArea[m.area] = append(byArea[m.area], m)
	}
	var b strings.Builder
	b.WriteString(`# veiniumd RPC reference

<!-- Generated by tools/rpcdoc from node/rpc/methods.go and node/rpc/methods_more.go. Do not edit by hand:
     run "go run ./tools/rpcdoc" after changing a method or its usage line. -->

JSON-RPC 1.0 / 2.0 over HTTP POST on 127.0.0.1 (mainnet 7741, testnet 17741, regtest 27741), HTTP basic auth
with ` + "`-rpcuser`/`-rpcpassword`" + ` or the cookie file ` + "`<datadir>/.cookie`" + ` (read by ` + "`veinium-cli`" + `).
Method names, parameters and error codes follow Bitcoin Core where the method exists there. Protocol details,
error codes and result fields: [node/rpc/README.md](../node/rpc/README.md).

` + "```sh" + `
veinium-cli -testnet help                  # list every method with its usage line
veinium-cli -testnet help getblocktemplate # usage of one method
curl -s --user "$(cat ~/.veinium/testnet3/.cookie)" -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}' http://127.0.0.1:17741/
` + "```" + `

Notation: ` + "`[x]`" + ` is optional, ` + "`[x=v]`" + ` optional with default v, ` + "`a|b`" + ` one of the values. Algorithms are
named as in the registry: ` + strings.Join(types.AllAlgos.Names(), ", ") + `.

`)
	fmt.Fprintf(&b, "%d methods:", len(ms))
	for i, a := range areas {
		t := areaTitles[a]
		if t == "" {
			t = a
		}
		if i > 0 {
			b.WriteString(" ·")
		}
		fmt.Fprintf(&b, " [%s](#%s) (%d)", t, anchor(t), len(byArea[a]))
	}
	b.WriteString("\n")
	for _, a := range areas {
		t := areaTitles[a]
		if t == "" {
			t = a
		}
		fmt.Fprintf(&b, "\n## %s\n\n| method | usage | description |\n|---|---|---|\n", t)
		list := byArea[a]
		sort.SliceStable(list, func(i, j int) bool { return list[i].name < list[j].name })
		for _, m := range list {
			u, ok := us[m.name]
			if !ok {
				u = m.name
			}
			syn, desc, _ := strings.Cut(u, ": ")
			fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", m.name, mdEscape(syn), mdEscape(desc))
		}
	}
	var orphan []string
	known := map[string]bool{}
	for _, m := range ms {
		known[m.name] = true
	}
	for k := range us {
		if !known[k] {
			orphan = append(orphan, k)
		}
	}
	if len(orphan) > 0 {
		sort.Strings(orphan)
		return nil, fmt.Errorf("usage lines without a handler: %s", strings.Join(orphan, ", "))
	}
	return []byte(b.String()), nil
}

// anchor is the GitHub heading anchor of a title.
func anchor(t string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(t) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

// ---- CLI reference

var programs = []struct{ name, about string }{
	{"veiniumd", "the full node (P2P, chain, mempool, wallet, JSON-RPC, mining RPCs). Every flag can also be set " +
		"in `veinium.conf` as `name=value` (without the dash); command-line flags win over the file."},
	{"veinium-cli", "the JSON-RPC client: `veinium-cli [flags] method [params...]`. Params that parse as JSON are " +
		"sent as JSON, everything else as strings."},
	{"veinium-explorer", "the block explorer (HTML pages and JSON API) that follows a node over RPC."},
	{"veinium-wallet", "the desktop wallet: serves its UI on 127.0.0.1 and opens it in the browser."},
	{"vein-mergesim", "the merged-mining simulator used to test pool integrations against a regtest node."},
	{"vein-loadtest", "the load tester (transactions, blocks, RPC) for local test networks."},
}

func cliDoc(root string) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "rpcdoc-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	// Placeholders instead of this machine's directories in the documented defaults.
	env := append(os.Environ(), "APPDATA=%APPDATA%", "HOME=~", "USERPROFILE=~", "XDG_CONFIG_HOME=~/.config")
	var b strings.Builder
	b.WriteString(`# Command-line reference

<!-- Generated by "go run ./tools/rpcdoc -cli" from the -h output of each program. Do not edit by hand. -->

Default directories are shown with placeholders: ` + "`%APPDATA%`" + ` on Windows; on Linux the base directory is
` + "`~/.veinium`" + ` and on macOS ` + "`~/Library/Application Support/Veinium`" + `. Every program also accepts ` + "`-version`" + `.
Boolean flags are written ` + "`-flag`" + ` or ` + "`-flag=false`" + `.

`)
	for _, p := range programs {
		b.WriteString(fmt.Sprintf("- [%s](#%s)\n", p.name, anchor(p.name)))
	}
	for _, p := range programs {
		bin := filepath.Join(tmp, p.name)
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		build := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/"+p.name)
		build.Dir = root
		build.Stderr = os.Stderr
		if err := build.Run(); err != nil {
			return nil, fmt.Errorf("go build %s: %w", p.name, err)
		}
		var outb bytes.Buffer
		run := exec.Command(bin, "-h")
		run.Env, run.Stdout, run.Stderr = env, &outb, &outb
		_ = run.Run() // -h exits 0 or 2 depending on the flag set
		text := strings.ReplaceAll(outb.String(), "\r\n", "\n")
		text = strings.ReplaceAll(text, bin, p.name) // "Usage of /tmp/.../veiniumd:" -> "Usage of veiniumd:"
		if !strings.Contains(text, "-") {
			return nil, fmt.Errorf("%s -h printed no flags", p.name)
		}
		fmt.Fprintf(&b, "\n## %s\n\n%s\n\n```text\n%s\n```\n", p.name, strings.ToUpper(p.about[:1])+p.about[1:],
			strings.TrimRight(text, "\n"))
	}
	return []byte(b.String()), nil
}
