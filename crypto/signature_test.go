package crypto

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/AbeyFoundation/go-abey/common/hexutil"
)

// Vectors produced by the cgo (libsecp256k1) implementation. Running these
// tests with CGO_ENABLED=0 checks that the pure Go (btcec) implementation
// gives the same results.
var (
	testKeyHex  = "289c2857d4598e37fb9647507e47a309d6133539bf21a8b9cb6df88fd5232032"
	testmsg     = hexutil.MustDecode("0x13469d4a76b92c2b3def0fda6f997107aeeff3def96acf25e00a2be6685964c9")
	testsig     = hexutil.MustDecode("0x3c1e21e08cc3e7c6b1070d305a5c49c999d17a5361f7fba09467981ee0cadc277519625e560f57ddabee46009f83ff4f6d5673624e569d25f90d30c6b9070ce500")
	testpubkey  = hexutil.MustDecode("0x047db227d7094ce215c3a0f57e1bcc732551fe351f94249471934567e0f5dc1bf795962b8cccb87a2eb56b29fbe37d614e2f4c3c45b789ae4f1f51f4cb21972ffd")
	testpubkeyc = hexutil.MustDecode("0x037db227d7094ce215c3a0f57e1bcc732551fe351f94249471934567e0f5dc1bf7")
)

func TestSignDeterministic(t *testing.T) {
	key, err := HexToECDSA(testKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(testmsg, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, testsig) {
		t.Errorf("signature mismatch:\n got %x\nwant %x", sig, testsig)
	}
	if _, err := Sign(testmsg[:31], key); err == nil {
		t.Error("expected error for short hash")
	}
}

func TestEcrecover(t *testing.T) {
	pub, err := Ecrecover(testmsg, testsig)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, testpubkey) {
		t.Errorf("pubkey mismatch:\n got %x\nwant %x", pub, testpubkey)
	}
	key, err := SigToPub(testmsg, testsig)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(FromECDSAPub(key), testpubkey) {
		t.Errorf("SigToPub mismatch: got %x", FromECDSAPub(key))
	}
	if _, err := Ecrecover(testmsg, testsig[:64]); err == nil {
		t.Error("expected error for short signature")
	}
}

func TestVerifySignature(t *testing.T) {
	sig := testsig[:64]
	if !VerifySignature(testpubkey, testmsg, sig) {
		t.Error("valid signature rejected")
	}
	if !VerifySignature(testpubkeyc, testmsg, sig) {
		t.Error("valid signature rejected with compressed key")
	}
	if VerifySignature(testpubkey, Keccak256([]byte("other")), sig) {
		t.Error("signature accepted for a different message")
	}
	if VerifySignature(testpubkey, testmsg, testsig) {
		t.Error("65-byte signature accepted")
	}
	if VerifySignature(testpubkey[:10], testmsg, sig) {
		t.Error("invalid public key accepted")
	}
	// The high-S twin of a valid signature is malleable and must be rejected.
	s := new(big.Int).SetBytes(sig[32:])
	highS := make([]byte, 64)
	copy(highS, sig[:32])
	new(big.Int).Sub(secp256k1N, s).FillBytes(highS[32:])
	if VerifySignature(testpubkey, testmsg, highS) {
		t.Error("malleable high-S signature accepted")
	}
}

func TestCompressPubkey(t *testing.T) {
	key, err := DecompressPubkey(testpubkeyc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(FromECDSAPub(key), testpubkey) {
		t.Errorf("decompressed key mismatch: got %x", FromECDSAPub(key))
	}
	if !bytes.Equal(CompressPubkey(key), testpubkeyc) {
		t.Errorf("compressed key mismatch: got %x", CompressPubkey(key))
	}
	if _, err := DecompressPubkey(testpubkey); err == nil {
		t.Error("expected error for uncompressed input")
	}
}

// TestSignInvalidKey covers keys both implementations reject. (The cgo signer
// accepts a negative D by signing with |D|; key decoders never produce one.)
func TestSignInvalidKey(t *testing.T) {
	key, err := HexToECDSA(testKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]*big.Int{
		"zero":     new(big.Int),
		"order":    new(big.Int).Set(secp256k1N),
		"oversize": new(big.Int).Lsh(big.NewInt(1), 300),
	} {
		bad := *key
		bad.D = d
		if _, err := Sign(testmsg, &bad); err == nil {
			t.Errorf("%s: expected error for invalid private key", name)
		}
	}
}
