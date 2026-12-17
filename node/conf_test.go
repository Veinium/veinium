package node

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseConf(t *testing.T) {
	p := filepath.Join(t.TempDir(), ConfFileName)
	os.WriteFile(p, []byte(`# comment
rpcuser = alice   # trailing comment
-server
addnode=1.2.3.4:7740
test.port=17999
[test]
rpcport=17001
[regtest]
rpcport=27001
[main]
addnode=5.6.7.8:7740
`), 0o600)
	got, err := ConfArgs(p, "testnet")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-rpcuser=alice", "-server=1", "-addnode=1.2.3.4:7740", "-port=17999", "-rpcport=17001"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("testnet: %v", got)
	}
	got, _ = ConfArgs(p, "mainnet")
	if want := []string{"-rpcuser=alice", "-server=1", "-addnode=1.2.3.4:7740", "-addnode=5.6.7.8:7740"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mainnet: %v", got)
	}
	if kv, err := ParseConf(filepath.Join(t.TempDir(), "missing.conf"), "regtest"); err != nil || kv != nil {
		t.Fatal("missing file must be empty, not an error")
	}
	os.WriteFile(p, []byte("[test\n"), 0o600)
	if _, err := ParseConf(p, "testnet"); err == nil {
		t.Fatal("bad section accepted")
	}
	if filepath.Base(DefaultConfPath()) != ConfFileName {
		t.Fatal("conf path")
	}
}
