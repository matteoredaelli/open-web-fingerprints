// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestServer(t *testing.T) {
	s := &Server{Name: "t", Version: "1", Tools: []Tool{
		{Name: "echo", Description: "d", InputSchema: map[string]any{"type": "object"},
			Call: func(_ context.Context, a json.RawMessage) (string, error) {
				var v struct{ Text string }
				if err := json.Unmarshal(a, &v); err != nil {
					return "", err
				}
				if v.Text == "boom" {
					return "", errors.New("failed")
				}
				return v.Text, nil
			}},
	}}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"text":"boom"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope"}}`,
		`not json`,
		`{"jsonrpc":"2.0","id":6,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":7,"method":"resources/list"}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := s.Serve(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 8 { // the notification gets no answer
		t.Fatalf("%d answers:\n%s", len(lines), out.String())
	}
	var got []map[string]any
	for _, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
	}
	if got[0]["result"].(map[string]any)["protocolVersion"] != ProtocolVersion {
		t.Errorf("initialize: %v", got[0])
	}
	if tools := got[1]["result"].(map[string]any)["tools"].([]any); len(tools) != 1 || tools[0].(map[string]any)["name"] != "echo" {
		t.Errorf("tools/list: %v", got[1])
	}
	text := func(m map[string]any) (string, bool) {
		r := m["result"].(map[string]any)
		return r["content"].([]any)[0].(map[string]any)["text"].(string), r["isError"].(bool)
	}
	if tx, e := text(got[2]); tx != "hi" || e {
		t.Errorf("call: %v", got[2])
	}
	if tx, e := text(got[3]); tx != "failed" || !e {
		t.Errorf("tool failure is a result with isError: %v", got[3])
	}
	if got[4]["error"].(map[string]any)["code"].(float64) != -32602 {
		t.Errorf("unknown tool: %v", got[4])
	}
	if got[5]["error"].(map[string]any)["code"].(float64) != -32700 {
		t.Errorf("parse error: %v", got[5])
	}
	if got[7]["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Errorf("unknown method: %v", got[7])
	}
}
