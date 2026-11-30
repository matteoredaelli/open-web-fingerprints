// Copyright 2026 Matteo Redaelli
// SPDX-License-Identifier: GPL-3.0-or-later

// Package mcp is a small Model Context Protocol server over standard input and output
// (newline-delimited JSON-RPC 2.0). It implements what a tool server needs: initialize, ping,
// tools/list and tools/call. It has no dependency besides the standard library.
//
// What a tool returns is text for a model to read. The scanner's results hold text that the
// scanned sites wrote; a tool must keep that text out of what it returns or say so, because a
// model may treat it as an instruction.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

// ProtocolVersion is the protocol revision this server speaks. A client that asks for another
// gets this one back and decides whether it can continue.
const ProtocolVersion = "2025-06-18"

// Tool is one tool the server offers.
type Tool struct {
	Name        string
	Description string
	// InputSchema is a JSON Schema object for the arguments.
	InputSchema map[string]any
	// Call runs the tool. A returned error is reported to the model as a tool failure, not as
	// a protocol error.
	Call func(ctx context.Context, args json.RawMessage) (string, error)
}

// Server serves tools.
type Server struct {
	Name, Version string
	Tools         []Tool
	mu            sync.Mutex
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// maxLine bounds one incoming message.
const maxLine = 1 << 20

// Serve reads requests from in and writes responses to out until in ends or ctx is done. Requests
// are handled one at a time, in order.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			if err := s.write(out, response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}}); err != nil {
				return err
			}
			continue
		}
		if len(req.ID) == 0 { // a notification: no answer
			continue
		}
		res := s.handle(ctx, req)
		if err := s.write(out, res); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) write(out io.Writer, r response) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = out.Write(append(b, '\n'))
	return err
}

func (s *Server) handle(ctx context.Context, req request) response {
	res := response{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		res.Result = map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": s.Name, "version": s.Version},
		}
	case "ping":
		res.Result = map[string]any{}
	case "tools/list":
		list := make([]map[string]any, 0, len(s.Tools))
		for _, t := range s.Tools {
			list = append(list, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.InputSchema})
		}
		res.Result = map[string]any{"tools": list}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			res.Error = &rpcError{-32602, "invalid params"}
			return res
		}
		var tool *Tool
		for i := range s.Tools {
			if s.Tools[i].Name == p.Name {
				tool = &s.Tools[i]
			}
		}
		if tool == nil {
			res.Error = &rpcError{-32602, fmt.Sprintf("unknown tool %q", p.Name)}
			return res
		}
		if len(p.Arguments) == 0 {
			p.Arguments = json.RawMessage("{}")
		}
		text, err := tool.Call(ctx, p.Arguments)
		isErr := err != nil
		if isErr {
			text = err.Error()
		}
		res.Result = map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isErr}
	default:
		res.Error = &rpcError{-32601, "method not found"}
	}
	return res
}
