package abey

import (
	"strings"
	"testing"
	"time"
)

func strPtr(s string) *string { return &s }

func TestJSTracerTimeout(t *testing.T) {
	tests := []struct {
		name    string
		tracer  string
		timeout *string
		want    time.Duration
		wantErr string
	}{
		{name: "builtin default timeout", tracer: "callTracer", want: defaultTraceTimeout},
		{name: "builtin custom timeout", tracer: "prestateTracer", timeout: strPtr("2s"), want: 2 * time.Second},
		{name: "timeout capped", tracer: "callTracer", timeout: strPtr("10m"), want: maxTraceTimeout},
		{name: "timeout at cap", tracer: "callTracer", timeout: strPtr("10s"), want: maxTraceTimeout},
		{name: "invalid timeout", tracer: "callTracer", timeout: strPtr("soon"), wantErr: "invalid duration"},
		{name: "custom javascript rejected", tracer: "{step: function() {}, fault: function() {}, result: function() {}}", wantErr: "only built-in tracers are allowed"},
		{name: "unknown name rejected", tracer: "fooTracer", wantErr: "only built-in tracers are allowed"},
		{name: "empty name rejected", tracer: "", wantErr: "only built-in tracers are allowed"},
		{name: "evmdis disabled", tracer: "evmdisTracer", wantErr: "only built-in tracers are allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := jsTracerTimeout(&TraceConfig{Tracer: strPtr(tt.tracer), Timeout: tt.timeout})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("timeout = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidateTraceConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  *TraceConfig
		wantErr bool
	}{
		{name: "nil config", config: nil},
		{name: "struct logger", config: &TraceConfig{}},
		{name: "builtin tracer", config: &TraceConfig{Tracer: strPtr("callTracer")}},
		{name: "custom javascript", config: &TraceConfig{Tracer: strPtr("{result: function() {}}")}, wantErr: true},
		{name: "disabled tracer", config: &TraceConfig{Tracer: strPtr("evmdisTracer")}, wantErr: true},
		{name: "invalid timeout", config: &TraceConfig{Tracer: strPtr("callTracer"), Timeout: strPtr("soon")}, wantErr: true},
	}
	for _, tt := range tests {
		if err := validateTraceConfig(tt.config); (err != nil) != tt.wantErr {
			t.Errorf("%s: got error %v, want error %v", tt.name, err, tt.wantErr)
		}
	}
}
