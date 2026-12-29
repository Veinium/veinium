// Package p2p implements the Veinium peer-to-peer protocol (SPEC §10): message framing, version handshake,
// headers-first sync, inv relay of blocks and transactions, addr gossip, ping/pong and peer scoring.
package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"

	"github.com/Veinium/veinium/core/types"
)

// Protocol constants.
const (
	// ProtocolVersion 2 (v1.0.0): the node enforces the launch anchor of block 1 (consensus.CheckLaunchAnchor).
	// The wire format is the one of version 1.
	ProtocolVersion = 2
	MaxPayload      = 4 << 20 // > MaxBlockSize (2 MB); checked before reading the payload
	MaxHeadersMsg   = 2000
	MaxInvMsg       = 50000
	MaxLocator      = 101
	MaxAddrMsg      = 1000
	headerLen       = 24

	InvTx    = 1
	InvBlock = 2
)

var (
	errBadMagic    = errors.New("p2p: bad magic")
	errBadChecksum = errors.New("p2p: bad checksum")
	errTooLarge    = errors.New("p2p: payload too large")
)

// Message is a framed P2P message.
type Message struct {
	Command string
	Payload []byte
}

// WriteMessage frames and writes a message: magic(4) | command(12, NUL padded) | length u32 | checksum(4) | payload.
func WriteMessage(w io.Writer, magic [4]byte, cmd string, payload []byte) error {
	if len(cmd) > 12 {
		return fmt.Errorf("p2p: command too long: %q", cmd)
	}
	buf := make([]byte, headerLen+len(payload))
	copy(buf[0:4], magic[:])
	copy(buf[4:16], cmd)
	binary.LittleEndian.PutUint32(buf[16:], uint32(len(payload)))
	sum := types.DoubleSHA256(payload)
	copy(buf[20:24], sum[:4])
	copy(buf[24:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadMessage reads one framed message.
func ReadMessage(r io.Reader, magic [4]byte) (*Message, error) {
	var hdr [headerLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[0:4], magic[:]) {
		return nil, errBadMagic
	}
	cmdb := hdr[4:16]
	if i := bytes.IndexByte(cmdb, 0); i >= 0 {
		for _, c := range cmdb[i:] {
			if c != 0 {
				return nil, errors.New("p2p: bad command padding")
			}
		}
		cmdb = cmdb[:i]
	}
	n := binary.LittleEndian.Uint32(hdr[16:])
	if n > MaxPayload {
		return nil, errTooLarge
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	sum := types.DoubleSHA256(payload)
	if !bytes.Equal(sum[:4], hdr[20:24]) {
		return nil, errBadChecksum
	}
	return &Message{Command: string(cmdb), Payload: payload}, nil
}

// ---- payloads

// VersionMsg is the handshake payload.
type VersionMsg struct {
	Version     int32
	Services    uint64
	Timestamp   int64
	Nonce       uint64
	UserAgent   string
	StartHeight int32
	ListenPort  uint16
}

func (v *VersionMsg) Encode() []byte {
	var w bytes.Buffer
	binary.Write(&w, binary.LittleEndian, v.Version)
	binary.Write(&w, binary.LittleEndian, v.Services)
	binary.Write(&w, binary.LittleEndian, v.Timestamp)
	binary.Write(&w, binary.LittleEndian, v.Nonce)
	types.WriteVarBytes(&w, []byte(v.UserAgent))
	binary.Write(&w, binary.LittleEndian, v.StartHeight)
	binary.Write(&w, binary.LittleEndian, v.ListenPort)
	return w.Bytes()
}

func DecodeVersion(b []byte) (*VersionMsg, error) {
	r := bytes.NewReader(b)
	v := &VersionMsg{}
	if err := binary.Read(r, binary.LittleEndian, &v.Version); err != nil {
		return nil, err
	}
	binary.Read(r, binary.LittleEndian, &v.Services)
	binary.Read(r, binary.LittleEndian, &v.Timestamp)
	if err := binary.Read(r, binary.LittleEndian, &v.Nonce); err != nil {
		return nil, err
	}
	ua, err := types.ReadVarBytes(r)
	if err != nil || len(ua) > 256 {
		return nil, errors.New("version: bad user agent")
	}
	v.UserAgent = string(ua)
	if err := binary.Read(r, binary.LittleEndian, &v.StartHeight); err != nil {
		return nil, err
	}
	if err := binary.Read(r, binary.LittleEndian, &v.ListenPort); err != nil {
		return nil, err
	}
	return v, nil
}

// Locator message (getheaders / getblocks): version u32 | count | hashes | stop hash.
type LocatorMsg struct {
	Locator []types.Hash
	Stop    types.Hash
}

func (m *LocatorMsg) Encode() []byte {
	var w bytes.Buffer
	binary.Write(&w, binary.LittleEndian, uint32(ProtocolVersion))
	types.WriteVarInt(&w, uint64(len(m.Locator)))
	for _, h := range m.Locator {
		w.Write(h[:])
	}
	w.Write(m.Stop[:])
	return w.Bytes()
}

func DecodeLocator(b []byte) (*LocatorMsg, error) {
	r := bytes.NewReader(b)
	var ver uint32
	if err := binary.Read(r, binary.LittleEndian, &ver); err != nil {
		return nil, err
	}
	n, err := types.ReadVarInt(r)
	if err != nil || n > MaxLocator {
		return nil, errors.New("locator: bad count")
	}
	m := &LocatorMsg{Locator: make([]types.Hash, n)}
	for i := range m.Locator {
		if _, err := io.ReadFull(r, m.Locator[i][:]); err != nil {
			return nil, err
		}
	}
	if _, err := io.ReadFull(r, m.Stop[:]); err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, errors.New("locator: trailing data")
	}
	return m, nil
}

// EncodeHeaders: count | (header80 | txcount varint = 0)*.
func EncodeHeaders(hs []types.Header) []byte {
	var w bytes.Buffer
	types.WriteVarInt(&w, uint64(len(hs)))
	for i := range hs {
		w.Write(hs[i].Bytes())
		w.WriteByte(0)
	}
	return w.Bytes()
}

func DecodeHeaders(b []byte) ([]types.Header, error) {
	r := bytes.NewReader(b)
	n, err := types.ReadVarInt(r)
	if err != nil || n > MaxHeadersMsg || n*81 != uint64(r.Len()) {
		return nil, errors.New("headers: bad count")
	}
	hs := make([]types.Header, n)
	buf := make([]byte, 81)
	for i := range hs {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		hs[i], _ = types.HeaderFromBytes(buf[:80])
	}
	if r.Len() != 0 {
		return nil, errors.New("headers: trailing data")
	}
	return hs, nil
}

// InvVect is an inventory item.
type InvVect struct {
	Type uint32
	Hash types.Hash
}

func EncodeInv(items []InvVect) []byte {
	var w bytes.Buffer
	types.WriteVarInt(&w, uint64(len(items)))
	for _, it := range items {
		binary.Write(&w, binary.LittleEndian, it.Type)
		w.Write(it.Hash[:])
	}
	return w.Bytes()
}

func DecodeInv(b []byte) ([]InvVect, error) {
	r := bytes.NewReader(b)
	n, err := types.ReadVarInt(r)
	if err != nil || n > MaxInvMsg || n*36 != uint64(r.Len()) { // exact size before allocating
		return nil, errors.New("inv: bad count")
	}
	items := make([]InvVect, n)
	for i := range items {
		if err := binary.Read(r, binary.LittleEndian, &items[i].Type); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(r, items[i].Hash[:]); err != nil {
			return nil, err
		}
	}
	if r.Len() != 0 {
		return nil, errors.New("inv: trailing data")
	}
	return items, nil
}

// NetAddr is an addr entry: time u32 | services u64 | ip [16] | port u16 big-endian (Bitcoin layout).
type NetAddr struct {
	Time     uint32
	Services uint64
	IP       net.IP
	Port     uint16
}

func (a NetAddr) String() string { return net.JoinHostPort(a.IP.String(), strconv.Itoa(int(a.Port))) }

func EncodeAddr(as []NetAddr) []byte {
	var w bytes.Buffer
	types.WriteVarInt(&w, uint64(len(as)))
	for _, a := range as {
		binary.Write(&w, binary.LittleEndian, a.Time)
		binary.Write(&w, binary.LittleEndian, a.Services)
		ip := a.IP.To16()
		if ip == nil {
			ip = make(net.IP, 16)
		}
		w.Write(ip)
		binary.Write(&w, binary.BigEndian, a.Port)
	}
	return w.Bytes()
}

func DecodeAddr(b []byte) ([]NetAddr, error) {
	r := bytes.NewReader(b)
	n, err := types.ReadVarInt(r)
	if err != nil || n > MaxAddrMsg || n*30 > uint64(r.Len()) {
		return nil, errors.New("addr: bad count")
	}
	as := make([]NetAddr, n)
	for i := range as {
		binary.Read(r, binary.LittleEndian, &as[i].Time)
		binary.Read(r, binary.LittleEndian, &as[i].Services)
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return nil, err
		}
		as[i].IP = net.IP(ip)
		if err := binary.Read(r, binary.BigEndian, &as[i].Port); err != nil {
			return nil, err
		}
	}
	return as, nil
}

func encodeU64(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

func decodeU64(b []byte) (uint64, error) {
	if len(b) != 8 {
		return 0, errors.New("bad u64 payload")
	}
	return binary.LittleEndian.Uint64(b), nil
}
