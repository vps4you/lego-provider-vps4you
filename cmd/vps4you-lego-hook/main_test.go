package main

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

type fakeHookProvider struct {
	calls []string
	err   error
}

func (f *fakeHookProvider) Present(domain, token, keyAuth string) error {
	f.calls = append(f.calls, "Present:"+domain+":"+token+":"+keyAuth)
	return f.err
}

func (f *fakeHookProvider) CleanUp(domain, token, keyAuth string) error {
	f.calls = append(f.calls, "CleanUp:"+domain+":"+token+":"+keyAuth)
	return f.err
}

func (f *fakeHookProvider) PresentRecord(fqdn, value string) error {
	f.calls = append(f.calls, "PresentRecord:"+fqdn+":"+value)
	return f.err
}

func (f *fakeHookProvider) CleanUpRecord(fqdn, value string) error {
	f.calls = append(f.calls, "CleanUpRecord:"+fqdn+":"+value)
	return f.err
}

func TestIsRawModeEnv(t *testing.T) {
	t.Setenv("VPS4YOU_HOOK_RAW", "")
	t.Setenv("EXEC_MODE", "")
	if isRawModeEnv() {
		t.Fatal("expected false when neither env var is set")
	}

	t.Setenv("EXEC_MODE", " raw ")
	if !isRawModeEnv() {
		t.Fatal("expected true for EXEC_MODE=raw")
	}

	t.Setenv("EXEC_MODE", "RAW")
	if !isRawModeEnv() {
		t.Fatal("expected true for EXEC_MODE=RAW")
	}

	t.Setenv("EXEC_MODE", "DEFAULT")
	t.Setenv("VPS4YOU_HOOK_RAW", "true")
	if !isRawModeEnv() {
		t.Fatal("expected true for VPS4YOU_HOOK_RAW=true")
	}
}

func TestExecuteHookHandlesDoubleDashAndRawMode(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		raw       bool
		provErr   error
		wantCode  int
		wantCalls []string
	}{
		{
			name:      "present standard",
			args:      []string{"present", "_acme-challenge.example.hu", "tok"},
			wantCode:  0,
			wantCalls: []string{"PresentRecord:_acme-challenge.example.hu:tok"},
		},
		{
			name:      "present standard with double dash",
			args:      []string{"present", "--", "_acme-challenge.example.hu", "tok"},
			wantCode:  0,
			wantCalls: []string{"PresentRecord:_acme-challenge.example.hu:tok"},
		},
		{
			name:      "cleanup standard with double dash",
			args:      []string{"cleanup", "--", "_acme-challenge.example.hu", "tok"},
			wantCode:  0,
			wantCalls: []string{"CleanUpRecord:_acme-challenge.example.hu:tok"},
		},
		{
			name:      "present raw with double dash",
			args:      []string{"present", "--", "example.hu", "tok", "keyAuth"},
			raw:       true,
			wantCode:  0,
			wantCalls: []string{"Present:example.hu:tok:keyAuth"},
		},
		{
			name:      "cleanup raw with double dash",
			args:      []string{"cleanup", "--", "example.hu", "tok", "keyAuth"},
			raw:       true,
			wantCode:  0,
			wantCalls: []string{"CleanUp:example.hu:tok:keyAuth"},
		},
		{
			name:     "missing args after double dash",
			args:     []string{"present", "--", "_acme-challenge.example.hu"},
			wantCode: 2,
		},
		{
			name:     "missing raw args after double dash",
			args:     []string{"cleanup", "--", "example.hu", "tok"},
			raw:      true,
			wantCode: 2,
		},
		{
			name:     "unknown action",
			args:     []string{"bogus"},
			wantCode: 2,
		},
		{
			name:      "provider error returns 1",
			args:      []string{"present", "--", "_acme-challenge.example.hu", "tok"},
			provErr:   errors.New("boom"),
			wantCode:  1,
			wantCalls: []string{"PresentRecord:_acme-challenge.example.hu:tok"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prov := &fakeHookProvider{err: tc.provErr}
			var stderr bytes.Buffer
			code := executeHook("vps4you-lego-hook", tc.args, tc.raw, prov, &stderr)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d (stderr=%q)", code, tc.wantCode, stderr.String())
			}
			if !reflect.DeepEqual(prov.calls, tc.wantCalls) {
				t.Fatalf("calls = %v, want %v", prov.calls, tc.wantCalls)
			}
		})
	}
}
