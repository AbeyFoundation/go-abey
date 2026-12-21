package tracers

import (
	"encoding/json"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AbeyFoundation/go-abey/abeydb"
	"github.com/AbeyFoundation/go-abey/common"
	"github.com/AbeyFoundation/go-abey/common/math"
	"github.com/AbeyFoundation/go-abey/core"
	"github.com/AbeyFoundation/go-abey/core/types"
	"github.com/AbeyFoundation/go-abey/core/vm"
	"github.com/AbeyFoundation/go-abey/crypto"
	"github.com/AbeyFoundation/go-abey/params"
	"github.com/AbeyFoundation/go-abey/rlp"
	"github.com/AbeyFoundation/go-abey/tests"
)

// callTracerFixture is one of the call tracer test cases in testdata.
type callTracerFixture struct {
	Genesis struct {
		Alloc  types.GenesisAlloc `json:"alloc"`
		Config struct {
			ChainID uint64 `json:"chainId"`
		} `json:"config"`
	} `json:"genesis"`
	Context struct {
		Number     math.HexOrDecimal64   `json:"number"`
		Difficulty *math.HexOrDecimal256 `json:"difficulty"`
		Time       math.HexOrDecimal64   `json:"timestamp"`
		GasLimit   math.HexOrDecimal64   `json:"gasLimit"`
		Miner      common.Address        `json:"miner"`
	} `json:"context"`
	Input  string          `json:"input"`
	Result json.RawMessage `json:"result"`
}

func loadFixture(t testing.TB, path string) *callTracerFixture {
	t.Helper()
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read fixture: %v", err)
	}
	fixture := new(callTracerFixture)
	if err := json.Unmarshal(blob, fixture); err != nil {
		t.Fatalf("failed to parse fixture: %v", err)
	}
	return fixture
}

// runFixture executes the fixture transaction with the given tracer and
// returns the raw tracer result.
func runFixture(t testing.TB, fixture *callTracerFixture, tracerName string) (json.RawMessage, error) {
	t.Helper()
	tracer, err := New(tracerName)
	if err != nil {
		t.Fatalf("failed to create tracer: %v", err)
	}
	return runFixtureWith(t, fixture, tracer)
}

// runFixtureWith executes the fixture transaction with an existing tracer.
func runFixtureWith(t testing.TB, fixture *callTracerFixture, tracer *Tracer) (json.RawMessage, error) {
	t.Helper()
	tx, from := decodeLegacyTx(t, common.FromHex(fixture.Input), fixture.Genesis.Config.ChainID)
	msg := types.NewMessage(from, tx.To, common.Address{}, tx.Nonce, tx.Value, nil, tx.Gas, tx.GasPrice, tx.Data, true)
	header := &types.Header{
		Number:   new(big.Int).SetUint64(uint64(fixture.Context.Number)),
		Time:     new(big.Int).SetUint64(uint64(fixture.Context.Time)),
		GasLimit: uint64(fixture.Context.GasLimit),
	}
	coinbase := fixture.Context.Miner
	ctx := core.NewEVMContext(msg, header, nil, (*big.Int)(fixture.Context.Difficulty), &coinbase)
	statedb := tests.MakePreState(abeydb.NewMemDatabase(), fixture.Genesis.Alloc)

	evm := vm.NewEVM(ctx, statedb, params.TestChainConfig, vm.Config{Debug: true, Tracer: tracer})
	if _, err := core.ApplyMessage(evm, msg, new(core.GasPool).AddGas(tx.Gas)); err != nil {
		t.Fatalf("failed to execute transaction: %v", err)
	}
	return tracer.GetResult()
}

// legacyTx is a plain Ethereum (EIP-155) transaction. The fixtures were
// recorded on Ethereum, whose wire format differs from Abey transactions.
type legacyTx struct {
	Nonce    uint64
	GasPrice *big.Int
	Gas      uint64
	To       *common.Address `rlp:"nil"`
	Value    *big.Int
	Data     []byte
	V, R, S  *big.Int
}

// decodeLegacyTx decodes an EIP-155 transaction and recovers its sender.
func decodeLegacyTx(t testing.TB, raw []byte, chainID uint64) (*legacyTx, common.Address) {
	t.Helper()
	tx := new(legacyTx)
	if err := rlp.DecodeBytes(raw, tx); err != nil {
		t.Fatalf("failed to decode transaction: %v", err)
	}
	// Pre-EIP-155 transactions use v = 27/28 and sign without the chain ID.
	var (
		sighash []byte
		recid   uint64
		err     error
	)
	if v := tx.V.Uint64(); v == 27 || v == 28 {
		sighash, err = rlpHash([]interface{}{tx.Nonce, tx.GasPrice, tx.Gas, tx.To, tx.Value, tx.Data})
		recid = v - 27
	} else {
		// EIP-155: v = recid + chainID*2 + 35
		sighash, err = rlpHash([]interface{}{tx.Nonce, tx.GasPrice, tx.Gas, tx.To, tx.Value, tx.Data, chainID, uint(0), uint(0)})
		recid = v - (chainID*2 + 35)
	}
	if err != nil {
		t.Fatalf("failed to hash transaction: %v", err)
	}
	sig := make([]byte, 65)
	copy(sig[32-len(tx.R.Bytes()):32], tx.R.Bytes())
	copy(sig[64-len(tx.S.Bytes()):64], tx.S.Bytes())
	sig[64] = byte(recid)
	pub, err := crypto.SigToPub(sighash, sig)
	if err != nil {
		t.Fatalf("failed to recover sender: %v", err)
	}
	return tx, crypto.PubkeyToAddress(*pub)
}

func rlpHash(v interface{}) ([]byte, error) {
	enc, err := rlp.EncodeToBytes(v)
	if err != nil {
		return nil, err
	}
	return crypto.Keccak256(enc), nil
}

// stripTime removes the non-deterministic "time" field from a call trace.
func stripTime(v interface{}) {
	if m, ok := v.(map[string]interface{}); ok {
		delete(m, "time")
		if calls, ok := m["calls"].([]interface{}); ok {
			for _, c := range calls {
				stripTime(c)
			}
		}
	}
}

// builtinTracers lists every JavaScript tracer bundled with the node.
var builtinTracers = []string{
	"callTracer", "prestateTracer", "4byteTracer", "noopTracer", "opcountTracer",
	"unigramTracer", "bigramTracer", "trigramTracer",
}

var updateGolden = flag.Bool("update", false, "regenerate golden tracer outputs")

// TestBuiltinTracersGolden runs every built-in tracer over the fixture
// transactions and compares the output with recorded golden files. The golden
// files were produced by the original Duktape implementation, so this guards
// the output format of the tracers Blockscout and other clients depend on.
func TestBuiltinTracersGolden(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "call_tracer_*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no tracer fixtures found: %v", err)
	}
	for _, file := range files {
		fixture := loadFixture(t, file)
		name := strings.TrimSuffix(filepath.Base(file), ".json")
		for _, tracerName := range builtinTracers {
			t.Run(name+"/"+tracerName, func(t *testing.T) {
				res, err := runFixture(t, fixture, tracerName)
				if err != nil {
					t.Fatalf("tracer failed: %v", err)
				}
				var have interface{}
				if err := json.Unmarshal(res, &have); err != nil {
					t.Fatalf("invalid tracer output: %v", err)
				}
				stripTime(have)
				haveJSON, _ := json.MarshalIndent(have, "", "  ")

				golden := filepath.Join("testdata", "golden", name+"."+tracerName+".json")
				if *updateGolden {
					if err := os.MkdirAll(filepath.Dir(golden), 0755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(golden, append(haveJSON, '\n'), 0644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(golden)
				if err != nil {
					t.Fatalf("missing golden file (run with -update): %v", err)
				}
				if string(append(haveJSON, '\n')) != string(want) {
					t.Fatalf("output mismatch for %s\nhave: %s\nwant: %s", golden, haveJSON, want)
				}
			})
		}
	}
}

// runCodeTx executes a call into a contract with the given bytecode.
func runCodeTx(t *testing.T, tracer *Tracer, code []byte) (json.RawMessage, error) {
	t.Helper()
	var (
		from = common.HexToAddress("0x1000000000000000000000000000000000000001")
		to   = common.HexToAddress("0x2000000000000000000000000000000000000002")
		gas  = uint64(100000)
	)
	alloc := types.GenesisAlloc{
		from: {Balance: new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)},
		to:   {Code: code, Balance: new(big.Int)},
	}
	msg := types.NewMessage(from, &to, common.Address{}, 0, new(big.Int), nil, gas, big.NewInt(1), nil, true)
	header := &types.Header{Number: big.NewInt(1), Time: big.NewInt(1), GasLimit: 10000000}
	ctx := core.NewEVMContext(msg, header, nil, new(big.Int), &common.Address{})
	statedb := tests.MakePreState(abeydb.NewMemDatabase(), alloc)

	evm := vm.NewEVM(ctx, statedb, params.TestChainConfig, vm.Config{Debug: true, Tracer: tracer})
	if _, err := core.ApplyMessage(evm, msg, new(core.GasPool).AddGas(gas)); err != nil {
		t.Fatalf("failed to execute transaction: %v", err)
	}
	return tracer.GetResult()
}

// TestBuiltinTracersFailedOpcode checks that built-in tracers still produce a
// result when an opcode fails before its operands or memory exist. Duktape
// returned zero values for such reads; aborting the whole trace would be a
// regression for mined transactions that contain a failing call.
func TestBuiltinTracersFailedOpcode(t *testing.T) {
	codes := map[string]string{
		// CALL with an empty stack: stack underflow.
		"stack underflow": "f1",
		// CALL whose input lies 16MB into memory: out of gas on expansion.
		"out of gas": "600060006020" + "6300ffffff" + "600060ff5af100",
	}
	for name, code := range codes {
		for _, tracerName := range builtinTracers {
			tracer, err := New(tracerName)
			if err != nil {
				t.Fatalf("%s: failed to create tracer: %v", tracerName, err)
			}
			if _, err := runCodeTx(t, tracer, common.FromHex(code)); err != nil {
				t.Errorf("%s/%s: trace failed: %v", name, tracerName, err)
			}
		}
	}
}
