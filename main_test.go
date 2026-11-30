package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeARTEX serves the subset of the ARTEX API the tools call. Tokens issued by
// login are "tok-N"; only the latest one is accepted, so tests can expire it.
type fakeARTEX struct {
	logins  atomic.Int32
	valid   atomic.Value // string
	patched map[string]any
}

func newFake(t *testing.T) (*fakeARTEX, *httptest.Server) {
	f := &fakeARTEX{}
	f.valid.Store("")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Username != "ARTEX" || body.Password != "secret-password" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"Incorrect username or password"}`)
			return
		}
		tok := fmt.Sprintf("tok-%d", f.logins.Add(1))
		f.valid.Store(tok)
		fmt.Fprintf(w, `{"token":%q}`, tok)
	})
	authed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+f.valid.Load().(string) {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"token is invalid or expired"}`)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"ok":true}`) })
	mux.HandleFunc("GET /api/exploration/findings/stats", authed(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"total":1}`) }))
	mux.HandleFunc("GET /api/tasks", authed(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"tasks":[{"id":"3"}]}`) }))
	mux.HandleFunc("GET /api/exploration/findings", authed(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("severity") != "high" || r.URL.Query().Get("limit") != "25" {
			t.Errorf("unexpected query %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, `{"items":[{"finding_id":"7","name":"Reflected XSS","severity":"high","status":"confirmed","verification_status":"verified","summary":"q param reflected","assets":[{"type":"endpoint","label":"GET https://a.example/search"}],"task_id":"3"}],"total":30,"page":1,"page_size":25}`)
	}))
	mux.HandleFunc("GET /api/exploration/findings/{id}", authed(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != "7" {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"finding not found"}`)
			return
		}
		fmt.Fprint(w, `{"finding_id":"7","name":"Reflected XSS","severity":"high","status":"confirmed","report_state":"none","summary":"q param reflected","evidence":"<script>alert(1)</script> echoed","report":"## Details\nfull report","poe_level":3,"verification_status":"verified","traffic_count":1}`)
	}))
	mux.HandleFunc("GET /api/exploration/findings/{id}/traffic", authed(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"finding_id":"7","version":1,"bindings":[{"id":"42","role":"proof","note":"payload reflected","snapshot":{"url":"https://a.example/search?q=x","method":"GET","status":200,"content_type":"text/html","req_len":120,"resp_len":5000}}]}`)
	}))
	mux.HandleFunc("GET /api/exploration/findings/{id}/traffic/{bid}/body", authed(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("side") != "response" || r.URL.Query().Get("offset") != "8192" {
			t.Errorf("unexpected body query %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, `{"content":"tail","offset":8192,"total":9000,"next_offset":9000,"truncated":false}`)
	}))
	mux.HandleFunc("PATCH /api/exploration/findings/{id}", authed(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&f.patched)
		fmt.Fprint(w, `{"finding_id":"7","name":"Reflected XSS","severity":"high","status":"false_positive","report_state":"none"}`)
	}))
	mux.HandleFunc("GET /api/report", authed(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "# Report for task %s\n", r.URL.Query().Get("task"))
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return f, srv
}

// session drives the server over its stdio framing and returns each response by id.
func session(t *testing.T, s *server, msgs ...string) map[int]map[string]any {
	t.Helper()
	var out bytes.Buffer
	s.out = &out
	if err := s.serve(context.Background(), strings.NewReader(strings.Join(msgs, "\n")+"\n")); err != nil {
		t.Fatal(err)
	}
	got := map[int]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad output line %q: %v", line, err)
		}
		id, _ := m["id"].(float64)
		got[int(id)] = m
	}
	return got
}

func callText(t *testing.T, resp map[string]any) (string, bool) {
	t.Helper()
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %v", resp)
	}
	content := res["content"].([]any)
	isErr, _ := res["isError"].(bool)
	return content[0].(map[string]any)["text"].(string), isErr
}

func call(id int, name, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, name, args)
}

func TestHandshakeAndToolList(t *testing.T) {
	_, srv := newFake(t)
	s := newServer(newAPIClient(srv.URL, "", "secret-password"), false, nil)
	got := session(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"bogus"}`,
	)
	if len(got) != 3 {
		t.Fatalf("want 3 responses (no reply to the notification), got %d", len(got))
	}
	init := got[1]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-03-26" {
		t.Fatalf("protocol not negotiated: %v", init["protocolVersion"])
	}
	var names []string
	for _, tl := range got[2]["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	if strings.Contains(strings.Join(names, ","), "update_finding") {
		t.Fatalf("write tool exposed without ARTEX_MCP_ALLOW_WRITE: %v", names)
	}
	if !strings.Contains(strings.Join(names, ","), "get_finding_traffic") {
		t.Fatalf("missing tools: %v", names)
	}
	if got[3]["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Fatalf("unknown method should be -32601: %v", got[3])
	}
}

func TestListAndGetFinding(t *testing.T) {
	_, srv := newFake(t)
	s := newServer(newAPIClient(srv.URL, "", "secret-password"), false, nil)
	got := session(t, s,
		call(1, "list_findings", `{"severity":"high"}`),
		call(2, "get_finding", `{"id":7}`),
		call(3, "get_finding_traffic", `{"id":"7","binding_id":"42","side":"response","offset":8192}`),
		call(4, "list_findings", `{"severity":"urgent"}`),
		call(5, "get_finding", `{"id":"99"}`),
		call(6, "get_task_report", `{"task_id":"3"}`),
	)
	text, _ := callText(t, got[1])
	for _, want := range []string{"Findings 1-1 of 30", "[HIGH] #7 Reflected XSS", "GET https://a.example/search", "page=2"} {
		if !strings.Contains(text, want) {
			t.Errorf("list_findings missing %q in:\n%s", want, text)
		}
	}
	text, _ = callText(t, got[2])
	for _, want := range []string{"# #7 Reflected XSS", "proof-of-exploit level 3", "full report", "binding_id 42: GET https://a.example/search?q=x → 200 (proof)"} {
		if !strings.Contains(text, want) {
			t.Errorf("get_finding missing %q in:\n%s", want, text)
		}
	}
	if text, _ = callText(t, got[3]); !strings.Contains(text, "bytes 8192-9000 of 9000") || !strings.Contains(text, "tail") {
		t.Errorf("traffic body page wrong:\n%s", text)
	}
	if text, isErr := callText(t, got[4]); !isErr || !strings.Contains(text, "severity must be one of") {
		t.Errorf("bad severity should be a tool error, got %q", text)
	}
	if text, isErr := callText(t, got[5]); !isErr || !strings.Contains(text, "404") {
		t.Errorf("missing finding should surface the 404, got %q", text)
	}
	if text, _ := callText(t, got[6]); !strings.Contains(text, "# Report for task 3") {
		t.Errorf("report wrong: %q", text)
	}
}

func TestReloginOnExpiredToken(t *testing.T) {
	f, srv := newFake(t)
	api := newAPIClient(srv.URL, "", "secret-password")
	if _, err := api.do(context.Background(), "GET", "/api/report", nil, nil); err != nil {
		t.Fatal(err)
	}
	f.valid.Store("tok-rotated-elsewhere") // e.g. the password was changed or the token expired
	_, err := api.do(context.Background(), "GET", "/api/report", nil, nil)
	if f.logins.Load() != 2 {
		t.Fatalf("expected a second login after 401, got %d logins", f.logins.Load())
	}
	if err != nil {
		t.Fatalf("request after re-login failed: %v", err)
	}
}

func TestUpdateFindingRequiresOptIn(t *testing.T) {
	f, srv := newFake(t)
	ro := newServer(newAPIClient(srv.URL, "", "secret-password"), false, nil)
	resp := session(t, ro, call(1, "update_finding", `{"id":"7","status":"false_positive"}`))[1]
	if resp["error"] == nil || f.patched != nil {
		t.Fatalf("read-only server must reject update_finding: %v", resp)
	}
	rw := newServer(newAPIClient(srv.URL, "", "secret-password"), true, nil)
	text, isErr := callText(t, session(t, rw, call(1, "update_finding", `{"id":"7","status":"false_positive"}`))[1])
	if isErr || f.patched["status"] != "false_positive" || !strings.Contains(text, "status false_positive") {
		t.Fatalf("update failed: %q patched=%v", text, f.patched)
	}
}

func TestCheck(t *testing.T) {
	_, srv := newFake(t)
	var out bytes.Buffer
	if code := runCheck(context.Background(), newAPIClient(srv.URL, "", "secret-password"), srv.URL, "", "secret-password", &out); code != 0 {
		t.Fatalf("check failed:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "READY") {
		t.Fatalf("no READY line:\n%s", out.String())
	}
	out.Reset()
	if code := runCheck(context.Background(), newAPIClient(srv.URL, "", "wrong"), srv.URL, "", "wrong", &out); code == 0 || !strings.Contains(out.String(), "rejected the credentials") {
		t.Fatalf("bad password should fail clearly:\n%s", out.String())
	}
	out.Reset()
	if code := runCheck(context.Background(), newAPIClient("http://127.0.0.1:1", "", "x"), "http://127.0.0.1:1", "", "x", &out); code == 0 || !strings.Contains(out.String(), "not reachable") {
		t.Fatalf("unreachable should fail clearly:\n%s", out.String())
	}
}
