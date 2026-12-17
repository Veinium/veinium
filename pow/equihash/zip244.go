package equihash

import "encoding/binary"

// v5 (ZIP 225 format, ZIP 244 txid) and v6 (ZIP 229 format and txid) transactions.
//
// Since NU5 the txid of a v5 transaction is not sha256d of its bytes but a tree of personalized BLAKE2b-256
// digests (ZIP 244 "TxId Digest"); v6 (NU6.3) adds an Ironwood component and moves the anchors from the txid
// to the auth digest (ZIP 229 "Transaction Identifiers, Auth Digests, and Signature Digests"). A Zcash block's
// merkle tree is built from these txids, so a merged-mining proof whose parent coinbase is v5/v6 is checked
// with the digest computed here.
// Sources: zcash/zips @ 4a2c78ac8a794330ed058056c71e5431d40023d7: zips/zip-0225.rst (v5 encoding),
// zips/zip-0244.rst (txid digest), zips/zip-0229.md (v6 encoding and digest changes).
//
// Mainnet status (checked 2026-12-16 on blocks 3683487..3683586 via api.blockchair.com): all 100 coinbases were
// v5 (20) or v6 (80), none v4. v4 transactions are invalid on Zcash since NU7 (ZIP 2003, activation height
// 3543405, ZIP 259), so a v4-only parser would reject every current Zcash parent.

const (
	saplingSpendV5Size  = 96  // cv nullifier rk
	saplingOutputV5Size = 756 // cv cmu ephemeralKey encCiphertext(580) outCiphertext(80)
	orchardActionSize   = 820 // cv nullifier rk cmx ephemeralKey encCiphertext(580) outCiphertext(80)
	encCiphertextSize   = 580
	maxShieldedCount    = 1 << 16
)

func readTxV5V6(r *reader, t *ZcashTx, start int) (*ZcashTx, error) {
	v6 := t.Version == 6
	t.ConsensusBranchID = r.u32()
	t.LockTime = r.u32()
	t.ExpiryHeight = r.u32()
	if r.err != nil {
		return nil, r.err
	}

	// T.1 header_digest
	var hb [20]byte
	binary.LittleEndian.PutUint32(hb[0:], t.Version|1<<31)
	binary.LittleEndian.PutUint32(hb[4:], t.VersionGroupID)
	binary.LittleEndian.PutUint32(hb[8:], t.ConsensusBranchID)
	binary.LittleEndian.PutUint32(hb[12:], t.LockTime)
	binary.LittleEndian.PutUint32(hb[16:], t.ExpiryHeight)
	headerDigest := blake2b256("ZTxIdHeadersHash", hb[:])

	// T.2 transparent_digest
	t.Inputs, t.Outputs = readTransparent(r)
	if r.err != nil {
		return nil, r.err
	}
	transparentDigest := transparentTxidDigest(t.Inputs, t.Outputs)

	// T.3 sapling_digest
	saplingDigest := readSaplingBundle(r, t, v6)

	// T.4 orchard_digest (v6: orchard_digest_v6, anchor moved to auth data)
	var orchardDigest [32]byte
	t.OrchardActions, orchardDigest = readOrchardBundle(r, v6, false)
	parts := [][]byte{headerDigest[:], transparentDigest[:], saplingDigest[:], orchardDigest[:]}
	if v6 {
		var ironwoodDigest [32]byte
		t.IronwoodActions, ironwoodDigest = readOrchardBundle(r, true, true)
		parts = append(parts, ironwoodDigest[:])
	}
	if r.err != nil {
		return nil, r.err
	}
	// txid_digest: personalization "ZcashTxHash_" || le32(consensusBranchId).
	var pers [16]byte
	copy(pers[:], "ZcashTxHash_")
	binary.LittleEndian.PutUint32(pers[12:], t.ConsensusBranchID)
	st := newBlake2b(32, &pers)
	for _, p := range parts {
		st.write(p)
	}
	copy(t.txid[:], st.sum(nil))
	t.Raw = r.b[start:r.off:r.off]
	return t, nil
}

// transparentTxidDigest is ZIP 244 T.2.
func transparentTxidDigest(ins []TxIn, outs []TxOut) [32]byte {
	if len(ins) == 0 && len(outs) == 0 {
		return blake2b256("ZTxIdTranspaHash")
	}
	prev := newBlake2b(32, personal16("ZTxIdPrevoutHash"))
	seq := newBlake2b(32, personal16("ZTxIdSequencHash"))
	var b [36]byte
	for _, in := range ins {
		copy(b[:32], in.PrevHash[:])
		binary.LittleEndian.PutUint32(b[32:], in.PrevIndex)
		prev.write(b[:36])
		binary.LittleEndian.PutUint32(b[:4], in.Sequence)
		seq.write(b[:4])
	}
	out := newBlake2b(32, personal16("ZTxIdOutputsHash"))
	var v [8]byte
	for _, o := range outs {
		binary.LittleEndian.PutUint64(v[:], uint64(o.Value))
		out.write(v[:])
		out.write(appendCompactSize(nil, uint64(len(o.ScriptPubKey))))
		out.write(o.ScriptPubKey)
	}
	return blake2b256("ZTxIdTranspaHash", prev.sum(nil), seq.sum(nil), out.sum(nil))
}

// readSaplingBundle parses the v5/v6 Sapling fields (ZIP 225; unchanged in ZIP 229) and returns sapling_digest
// (ZIP 244 T.3; for v6 the spends non-compact digest omits the anchor and uses "ZTxIdSSpendNH_v6").
func readSaplingBundle(r *reader, t *ZcashTx, v6 bool) [32]byte {
	nS := r.compactSize()
	if r.err != nil || nS > maxShieldedCount || nS > uint64(r.left()/saplingSpendV5Size) {
		r.fail(ErrTruncated)
		return [32]byte{}
	}
	spends := r.bytes(int(nS) * saplingSpendV5Size)
	nO := r.compactSize()
	if r.err != nil || nO > maxShieldedCount || nO > uint64(r.left()/saplingOutputV5Size) {
		r.fail(ErrTruncated)
		return [32]byte{}
	}
	outputs := r.bytes(int(nO) * saplingOutputV5Size)
	t.SaplingSpends, t.SaplingOutputs = int(nS), int(nO)
	var valueBalance, anchor []byte
	if nS+nO > 0 {
		valueBalance = r.bytes(8)
	}
	if nS > 0 {
		anchor = r.bytes(32)
	}
	r.skip(int(nS) * (192 + 64)) // vSpendProofsSapling, vSpendAuthSigsSapling
	r.skip(int(nO) * 192)        // vOutputProofsSapling
	if nS+nO > 0 {
		r.skip(64) // bindingSigSapling
	}
	if r.err != nil {
		return [32]byte{}
	}
	if nS+nO == 0 {
		return blake2b256("ZTxIdSaplingHash")
	}

	// T.3a sapling_spends_digest
	var spendsDigest [32]byte
	if nS == 0 {
		spendsDigest = blake2b256("ZTxIdSSpendsHash")
	} else {
		compact := newBlake2b(32, personal16("ZTxIdSSpendCHash"))
		nonPers := "ZTxIdSSpendNHash"
		if v6 {
			nonPers = "ZTxIdSSpendNH_v6"
		}
		noncompact := newBlake2b(32, personal16(nonPers))
		for i := 0; i < int(nS); i++ {
			s := spends[i*saplingSpendV5Size:]
			cv, nf, rk := s[0:32], s[32:64], s[64:96]
			compact.write(nf)
			noncompact.write(cv)
			if !v6 {
				noncompact.write(anchor) // v5: the shared anchor is hashed for each spend
			}
			noncompact.write(rk)
		}
		spendsDigest = blake2b256("ZTxIdSSpendsHash", compact.sum(nil), noncompact.sum(nil))
	}

	// T.3b sapling_outputs_digest
	var outputsDigest [32]byte
	if nO == 0 {
		outputsDigest = blake2b256("ZTxIdSOutputHash")
	} else {
		compact := newBlake2b(32, personal16("ZTxIdSOutC__Hash"))
		memos := newBlake2b(32, personal16("ZTxIdSOutM__Hash"))
		noncompact := newBlake2b(32, personal16("ZTxIdSOutN__Hash"))
		for i := 0; i < int(nO); i++ {
			o := outputs[i*saplingOutputV5Size:]
			cv, cmu, epk := o[0:32], o[32:64], o[64:96]
			enc := o[96 : 96+encCiphertextSize]
			out := o[96+encCiphertextSize : saplingOutputV5Size]
			compact.write(cmu)
			compact.write(epk)
			compact.write(enc[:52])
			memos.write(enc[52:564])
			noncompact.write(cv)
			noncompact.write(enc[564:])
			noncompact.write(out)
		}
		outputsDigest = blake2b256("ZTxIdSOutputHash", compact.sum(nil), memos.sum(nil), noncompact.sum(nil))
	}
	return blake2b256("ZTxIdSaplingHash", spendsDigest[:], outputsDigest[:], valueBalance)
}

// readOrchardBundle parses an Orchard-protocol bundle (Orchard in v5/v6, Ironwood in v6) and returns the
// action count and its txid digest (ZIP 244 T.4; ZIP 229 orchard_digest_v6 / ironwood_digest_v6).
func readOrchardBundle(r *reader, v6, ironwood bool) (int, [32]byte) {
	persBundle, persC, persM, persN := "ZTxIdOrchardHash", "ZTxIdOrcActCHash", "ZTxIdOrcActMHash", "ZTxIdOrcActNHash"
	switch {
	case ironwood:
		persBundle, persC, persM, persN = "ZTxIdIronwd_H_v6", "ZTxIdIrnActCH_v6", "ZTxIdIrnActMH_v6", "ZTxIdIrnActNH_v6"
	case v6:
		persBundle = "ZTxIdOrchardH_v6"
	}
	n := r.compactSize()
	if r.err != nil || n > maxShieldedCount || n > uint64(r.left()/orchardActionSize) {
		r.fail(ErrTruncated)
		return 0, [32]byte{}
	}
	actions := r.bytes(int(n) * orchardActionSize)
	if n == 0 {
		return 0, blake2b256(persBundle)
	}
	flags := r.bytes(1)
	valueBalance := r.bytes(8)
	anchor := r.bytes(32)
	proofLen := r.compactSize()
	if r.err != nil || proofLen > uint64(r.left()) {
		r.fail(ErrTruncated)
		return 0, [32]byte{}
	}
	r.skip(int(proofLen))
	r.skip(int(n) * 64) // vSpendAuthSigs
	r.skip(64)          // bindingSig
	if r.err != nil {
		return 0, [32]byte{}
	}
	compact := newBlake2b(32, personal16(persC))
	memos := newBlake2b(32, personal16(persM))
	noncompact := newBlake2b(32, personal16(persN))
	for i := 0; i < int(n); i++ {
		a := actions[i*orchardActionSize:]
		cv, nf, rk, cmx, epk := a[0:32], a[32:64], a[64:96], a[96:128], a[128:160]
		enc := a[160 : 160+encCiphertextSize]
		out := a[160+encCiphertextSize : orchardActionSize]
		compact.write(nf)
		compact.write(cmx)
		compact.write(epk)
		compact.write(enc[:52])
		memos.write(enc[52:564])
		noncompact.write(cv)
		noncompact.write(rk)
		noncompact.write(enc[564:])
		noncompact.write(out)
	}
	parts := [][]byte{compact.sum(nil), memos.sum(nil), noncompact.sum(nil), flags, valueBalance}
	if !v6 {
		parts = append(parts, anchor) // v5 only: ZIP 229 moves the anchor to the auth digest
	}
	return int(n), blake2b256(persBundle, parts...)
}

func appendCompactSize(b []byte, v uint64) []byte {
	switch {
	case v < 0xfd:
		return append(b, byte(v))
	case v <= 0xffff:
		return binary.LittleEndian.AppendUint16(append(b, 0xfd), uint16(v))
	case v <= 0xffffffff:
		return binary.LittleEndian.AppendUint32(append(b, 0xfe), uint32(v))
	}
	return binary.LittleEndian.AppendUint64(append(b, 0xff), v)
}
