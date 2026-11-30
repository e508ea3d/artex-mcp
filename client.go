package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// maxBody caps how much of one API response is read, so a huge export cannot
// exhaust memory before it is truncated for the assistant.
const maxBody = 32 << 20

// apiClient calls the ARTEX REST API with a Bearer session token. When a
// password is configured it logs in on first use and again when the token is
// rejected (tokens expire after 7 days and are revoked by a password change).
type apiClient struct {
	base     string
	password string
	http     *http.Client

	mu    sync.Mutex
	token string
}

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("ARTEX API %d: %s", e.Status, e.Msg) }

func newAPIClient(base, token, password string) *apiClient {
	return &apiClient{
		base:     strings.TrimRight(base, "/"),
		token:    token,
		password: password,
		http:     &http.Client{Timeout: 60 * time.Second},
	}
}

func (c *apiClient) currentToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" {
		return c.token, nil
	}
	return c.loginLocked(ctx)
}

func (c *apiClient) loginLocked(ctx context.Context) (string, error) {
	if c.password == "" {
		return "", errors.New("no ARTEX session: set ARTEX_TOKEN or ARTEX_PASSWORD")
	}
	body, _ := json.Marshal(map[string]string{"username": "ARTEX", "password": c.password})
	raw, status, err := c.send(ctx, http.MethodPost, "/api/auth/login", body, "")
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", &apiError{Status: status, Msg: "login failed: " + errMessage(raw)}
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" {
		return "", errors.New("login failed: no token in response")
	}
	c.token = out.Token
	return c.token, nil
}

// do performs an authenticated request and returns the raw body of a 2xx reply.
// A 401 with a configured password triggers one re-login and retry.
func (c *apiClient) do(ctx context.Context, method, path string, query url.Values, body any) ([]byte, error) {
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		tok, err := c.currentToken(ctx)
		if err != nil {
			return nil, err
		}
		raw, status, err := c.send(ctx, method, path, payload, tok)
		if err != nil {
			return nil, err
		}
		if status == http.StatusUnauthorized && attempt == 0 && c.password != "" {
			c.mu.Lock()
			if c.token == tok {
				c.token = ""
			}
			c.mu.Unlock()
			continue
		}
		if status < 200 || status > 299 {
			return nil, &apiError{Status: status, Msg: errMessage(raw)}
		}
		return raw, nil
	}
}

func (c *apiClient) send(ctx context.Context, method, path string, payload []byte, tok string) ([]byte, int, error) {
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return nil, 0, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("cannot reach ARTEX at %s: %w", c.base, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return raw, resp.StatusCode, err
}

// errMessage extracts {"error": "..."} from an ARTEX error body, else the raw text.
func errMessage(raw []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error != "" {
		return e.Error
	}
	s := strings.TrimSpace(string(raw))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
