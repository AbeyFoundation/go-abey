package tracers

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func simpleFixture(t *testing.T) *callTracerFixture {
	return loadFixture(t, filepath.Join("testdata", "call_tracer_simple.json"))
}

// runCode runs custom tracer code over the simple fixture transaction.
func runCode(t *testing.T, code string) (json.RawMessage, error) {
	t.Helper()
	tracer, err := New(code)
	if err != nil {
		t.Fatalf("failed to create tracer: %v", err)
	}
	return runFixtureWith(t, simpleFixture(t), tracer)
}

func TestTracerRequiresMethods(t *testing.T) {
	// step() is optional, as in go-ethereum.
	if _, err := New(`{fault: function() {}, result: function() {}}`); err != nil {
		t.Errorf("tracer without step() should be accepted: %v", err)
	}
	tests := []string{
		`{step: function() {}, result: function() {}}`,
		`{step: function() {}, fault: function() {}}`,
		`not valid javascript (`,
	}
	for _, code := range tests {
		if _, err := New(code); err == nil {
			t.Errorf("expected error for tracer %q", code)
		}
	}
}

func TestTracerBasicAccessors(t *testing.T) {
	res, err := runCode(t, `{
		steps: 0, ops: {}, maxDepth: 0,
		step: function(log, db) {
			this.steps++;
			this.ops[log.op.toString()] = true;
			if (log.getDepth() > this.maxDepth) { this.maxDepth = log.getDepth(); }
			log.stack.length(); log.getPC(); log.getGas(); log.getCost(); log.getRefund();
			toHex(log.contract.getAddress()); toHex(log.contract.getCaller());
			log.contract.getValue().toString(16);
		},
		fault: function() {},
		result: function(ctx, db) {
			return {
				steps: this.steps,
				hasCall: this.ops["CALL"] === true,
				maxDepth: this.maxDepth,
				type: ctx.type,
				from: toHex(ctx.from),
				gasUsed: ctx.gasUsed > 0,
				balance: db.getBalance(ctx.to).toString(16) !== "",
				code: toHex(db.getCode(ctx.to)).length > 2,
			};
		}
	}`)
	if err != nil {
		t.Fatalf("tracer failed: %v", err)
	}
	var out struct {
		Steps    int    `json:"steps"`
		HasCall  bool   `json:"hasCall"`
		MaxDepth int    `json:"maxDepth"`
		Type     string `json:"type"`
		From     string `json:"from"`
		GasUsed  bool   `json:"gasUsed"`
		Balance  bool   `json:"balance"`
		Code     bool   `json:"code"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		t.Fatalf("invalid output %s: %v", res, err)
	}
	if out.Steps == 0 || !out.HasCall || out.MaxDepth != 1 || out.Type != "CALL" ||
		out.From != "0xb436ba50d378d4bbc8660d312a13df6af6e89dfb" || !out.GasUsed || !out.Balance || !out.Code {
		t.Fatalf("unexpected tracer output: %s", res)
	}
}

// TestTracerOutOfBounds checks that invalid memory and stack access aborts the
// trace with an error instead of crashing the node.
func TestTracerOutOfBounds(t *testing.T) {
	accesses := []string{
		"log.memory.slice(-1, 10)",
		"log.memory.slice(10, 1)",
		"log.memory.slice(0, 1e9)",
		"log.memory.getUint(-5)",
		"log.memory.getUint(1e9)",
		"log.stack.peek(-1)",
		"log.stack.peek(1e6)",
		`slice(toWord("0x01"), 5, 100)`,
	}
	for _, access := range accesses {
		_, err := runCode(t, `{step: function(log) { `+access+`; }, fault: function() {}, result: function() { return 1; }}`)
		if err == nil || !strings.Contains(err.Error(), "out of bound") {
			t.Errorf("%s: expected out of bound error, got %v", access, err)
		}
	}
}

// TestTracerStopInterruptsLoop checks that Stop aborts JavaScript that never
// returns. The previous Duktape engine could not interrupt running code.
func TestTracerStopInterruptsLoop(t *testing.T) {
	tracer, err := New(`{step: function() { while (true) {} }, fault: function() {}, result: function() { return 1; }}`)
	if err != nil {
		t.Fatalf("failed to create tracer: %v", err)
	}
	timer := time.AfterFunc(100*time.Millisecond, func() { tracer.Stop(errors.New("execution timeout")) })
	defer timer.Stop()

	done := make(chan error, 1)
	go func() {
		_, err := runFixtureWith(t, simpleFixture(t), tracer)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "execution timeout") {
			t.Fatalf("expected timeout error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tracer was not interrupted")
	}
}

// TestTracerStopInResult checks that Stop also aborts a never ending result().
func TestTracerStopInResult(t *testing.T) {
	tracer, err := New(`{step: function() {}, fault: function() {}, result: function() { while (true) {} }}`)
	if err != nil {
		t.Fatalf("failed to create tracer: %v", err)
	}
	timer := time.AfterFunc(100*time.Millisecond, func() { tracer.Stop(errors.New("execution timeout")) })
	defer timer.Stop()

	done := make(chan error, 1)
	go func() {
		_, err := runFixtureWith(t, simpleFixture(t), tracer)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error from an interrupted result()")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("result() was not interrupted")
	}
}

// TestTracerDeepRecursion checks that unbounded recursion fails with a JS
// error instead of exhausting the Go stack.
func TestTracerDeepRecursion(t *testing.T) {
	_, err := runCode(t, `{
		step: function() {},
		fault: function() {},
		result: function() { var f = function(n) { return f(n + 1) + 1; }; return f(0); }
	}`)
	if err == nil || !strings.Contains(err.Error(), "maximum call stack size exceeded") {
		t.Fatalf("expected a stack overflow error, got %v", err)
	}
}

// TestTracerStepError checks that a JS exception is reported with context.
func TestTracerStepError(t *testing.T) {
	_, err := runCode(t, `{step: function() { throw new Error("boom"); }, fault: function() {}, result: function() { return 1; }}`)
	if err == nil || !strings.Contains(err.Error(), "boom") || !strings.Contains(err.Error(), "'step'") {
		t.Fatalf("expected step error, got %v", err)
	}
}
