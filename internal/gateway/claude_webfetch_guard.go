package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"

	"github.com/yetone/magpie/internal/netproxy"
	"github.com/yetone/magpie/internal/provider"
)

// ClaudeWebFetchGuardCommand is the hidden subcommand a Claude subscription
// run's PreToolUse WebFetch hook starts before Claude Code fetches a URL.
const ClaudeWebFetchGuardCommand = "claude-webfetch-guard"

// CheckClaudeWebFetchHook validates the URL in a Claude Code PreToolUse
// WebFetch hook payload on in. Any non-nil error makes cli.Main exit 2,
// which is the only exit code Claude Code 2.1.336 treats as blocking (exit 1,
// a timeout and a missing hook program all fail open, so the loopback guard
// proxy below enforces the same check on every outbound connection and
// redirect).
func CheckClaudeWebFetchHook(in io.Reader) error {
	b, err := io.ReadAll(io.LimitReader(in, 1<<20))
	if err != nil {
		return err
	}
	var payload struct {
		ToolName  string `json:"tool_name"`
		ToolInput struct {
			URL string `json:"url"`
		} `json:"tool_input"`
	}
	if err := json.Unmarshal(b, &payload); err != nil {
		return fmt.Errorf("invalid WebFetch hook input: %w", err)
	}
	if payload.ToolName != "" && !strings.EqualFold(payload.ToolName, "WebFetch") {
		return nil
	}
	raw := strings.TrimSpace(payload.ToolInput.URL)
	if raw == "" {
		return errors.New("WebFetch URL is empty")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// The hook subprocess inherits the run's loopback guard proxy in
	// HTTPS_PROXY; "direct" keeps ForRequest from reading that loopback URL
	// as the user's proxy while resolveFetchTarget checks public/fetchPrivate
	// and fake-IP answers (remote-proxy fake-IP is still refused by the
	// gateway's guard proxy, which holds the real choice).
	req, err := http.NewRequestWithContext(netproxy.With(ctx, "direct"), http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	_, err = resolveFetchTarget(req, nil, false)
	return err
}

func isClientFetchToolName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "webfetch", "web_fetch", "fetch_url", "read_url":
		return true
	}
	return false
}

// clientOffersFetch reports whether the client offered a URL-fetching tool of
// its own (declared on tools, including defer_loading, or carried inline in
// Anthropic's deferred tool_addition / tool_definition blocks). Anthropic's
// hosted server-side web_fetch_* tools carry no input_schema and are not
// client-executed, so they leave built-in WebFetch on.
func clientOffersFetch(req *Request, from provider.Protocol, body []byte) bool {
	for _, t := range req.Tools {
		if isClientFetchToolName(t.Name) {
			return true
		}
	}
	if from == provider.Anthropic && hasDeferredTools(body) {
		for _, t := range gjson.GetBytes(withoutDeferredTools(body), "tools").Array() {
			typ := t.Get("type").String()
			if typ != "" && typ != "custom" && !t.Get("input_schema").Exists() {
				continue
			}
			if isClientFetchToolName(t.Get("name").String()) {
				return true
			}
		}
	}
	return false
}

// claudeWebFetchHookCommand formats the PreToolUse command that runs exe's
// claude-webfetch-guard, with exe single-quoted for Claude Code's bash
// (and backslashes made slashes on Windows for Git Bash, as statusLine does).
func claudeWebFetchHookCommand(exe, goos string) string {
	if goos == "windows" {
		exe = strings.ReplaceAll(exe, `\`, "/")
	}
	return "'" + strings.ReplaceAll(exe, "'", `'\''`) + "' " + ClaudeWebFetchGuardCommand
}

func claudeRunSettingsWithFetchGuard(exe, goos string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(claudeRunSettings), &m); err != nil {
		panic(err)
	}
	m["hooks"] = map[string]any{
		"PreToolUse": []map[string]any{{
			"matcher": "WebFetch",
			"hooks": []map[string]any{{
				"type":    "command",
				"command": claudeWebFetchHookCommand(exe, goos),
			}},
		}},
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func claudeGuardEnv(env []string, guardURL string) []string {
	out := make([]string, 0, len(env)+8)
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		switch strings.ToUpper(k) {
		case "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		out = append(out, e)
	}
	return append(out,
		"HTTPS_PROXY="+guardURL, "https_proxy="+guardURL,
		"HTTP_PROXY="+guardURL, "http_proxy="+guardURL,
		"ALL_PROXY="+guardURL, "all_proxy="+guardURL,
		"NO_PROXY=", "no_proxy=",
	)
}

var (
	claudeGuardsMu    sync.Mutex
	claudeGuards      = map[string]string{}
	listenClaudeGuard = func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
)

func resolvedUpstreamProxy(choice string) *url.URL {
	probe, err := http.NewRequestWithContext(netproxy.With(context.Background(), choice), http.MethodGet, "https://api.anthropic.com", nil)
	if err != nil {
		return nil
	}
	up, _, err := netproxy.ForRequest(probe)
	if err != nil {
		return nil
	}
	return up
}

// claudeGuardProxy returns the loopback http:// address of the WebFetch guard
// proxy for choice, starting at most one listener per choice for the life of
// the gateway process.
func claudeGuardProxy(choice string) (string, error) {
	claudeGuardsMu.Lock()
	defer claudeGuardsMu.Unlock()
	if a, ok := claudeGuards[choice]; ok {
		return a, nil
	}
	ln, err := listenClaudeGuard()
	if err != nil {
		return "", err
	}
	if up := resolvedUpstreamProxy(choice); up != nil {
		for tries := 0; sameLoopbackPort(ln.Addr(), up); tries++ {
			held := ln
			if tries == 3 {
				held.Close()
				return "", fmt.Errorf("no loopback port apart from upstream proxy %s", up.Host)
			}
			ln, err = listenClaudeGuard()
			held.Close()
			if err != nil {
				return "", err
			}
		}
	}
	lnAddr := ln.Addr()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveClaudeGuardConn(c, lnAddr, choice)
		}
	}()
	a := "http://" + lnAddr.String()
	claudeGuards[choice] = a
	return a, nil
}

func sameLoopbackPort(a net.Addr, u *url.URL) bool {
	ta, ok := a.(*net.TCPAddr)
	if !ok || u.Port() != strconv.Itoa(ta.Port) {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

// isAnthropicTLS reports whether scheme://host:port is an Anthropic HTTPS
// endpoint on port 443. When an upstream proxy is configured, resolveFetchTarget
// forwards these hosts to the proxy by name without local DNS resolution; when
// proxy is nil, resolveFetchTarget still resolves, checks public ranges, and
// pins the IP.
func isAnthropicTLS(scheme, host, port string) bool {
	if scheme != "https" || port != "443" {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	return h == "anthropic.com" || strings.HasSuffix(h, ".anthropic.com") ||
		h == "claude.ai" || strings.HasSuffix(h, ".claude.ai") ||
		h == "platform.claude.com"
}

func serveClaudeGuardConn(c net.Conn, lnAddr net.Addr, choice string) {
	defer c.Close()
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(time.Minute))
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	if req.Method == http.MethodConnect {
		host, port, err := net.SplitHostPort(req.Host)
		if err != nil || host == "" || port == "" {
			writeGuardError(c, http.StatusBadRequest, "invalid CONNECT authority")
			return
		}
		ctx, cancel := context.WithTimeout(netproxy.With(context.Background(), choice), 30*time.Second)
		defer cancel()
		checkReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(host, port), nil)
		if err != nil {
			writeGuardError(c, http.StatusBadRequest, err.Error())
			return
		}
		ft, err := resolveFetchTarget(checkReq, nil, isAnthropicTLS("https", host, port))
		if err != nil {
			if errors.Is(err, errPrivateAddress) {
				writeGuardError(c, http.StatusForbidden, err.Error())
			} else {
				writeGuardError(c, http.StatusBadGateway, err.Error())
			}
			return
		}
		if ft.proxy != nil && sameLoopbackPort(lnAddr, ft.proxy) {
			writeGuardError(c, http.StatusBadGateway, "upstream proxy points to guard proxy")
			return
		}
		up, upReader, err := dialFetchTargetTunnel(ctx, ft)
		if err != nil {
			if errors.Is(err, errPrivateAddress) {
				writeGuardError(c, http.StatusForbidden, err.Error())
			} else {
				writeGuardError(c, http.StatusBadGateway, err.Error())
			}
			return
		}
		defer up.Close()
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, br); closeHalfWrite(up); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, upReader); closeHalfWrite(c); done <- struct{}{} }()
		<-done
		<-done
		return
	}

	if req.URL == nil || (req.URL.Scheme != "" && req.URL.Scheme != "http") {
		writeGuardError(c, http.StatusBadRequest, "unsupported proxy request")
		return
	}
	req.URL.Scheme = "http"
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	if req.URL.Hostname() == "" {
		writeGuardError(c, http.StatusBadRequest, "the URL names no host")
		return
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	res, err := (publicTransport{}).RoundTrip(req.WithContext(netproxy.With(req.Context(), choice)))
	if err != nil {
		if errors.Is(err, errPrivateAddress) {
			writeGuardError(c, http.StatusForbidden, err.Error())
		} else {
			writeGuardError(c, http.StatusBadGateway, err.Error())
		}
		return
	}
	defer res.Body.Close()
	res.Close = true
	_ = res.Write(c)
}

func dialFetchTargetTunnel(ctx context.Context, ft fetchTarget) (net.Conn, io.Reader, error) {
	target := ft.targetAddr()
	if ft.proxy == nil {
		c, err := dialPinned(ctx, ft.dialer, "tcp", target)
		return c, c, err
	}
	if netproxy.IsSOCKS(ft.proxy) {
		c, err := netproxy.DialSOCKS(ctx, ft.proxy, target)
		return c, c, err
	}
	if ft.proxy.Scheme == "http" || ft.proxy.Scheme == "https" {
		return dialHTTPProxyConnect(ctx, ft.proxy, target)
	}
	return nil, nil, fmt.Errorf("unsupported proxy scheme %q", ft.proxy.Scheme)
}

func dialHTTPProxyConnect(ctx context.Context, proxy *url.URL, target string) (net.Conn, io.Reader, error) {
	proxyAddr := proxy.Host
	if proxy.Port() == "" {
		port := "80"
		if proxy.Scheme == "https" {
			port = "443"
		}
		proxyAddr = net.JoinHostPort(proxy.Hostname(), port)
	}
	rawConn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, nil, err
	}
	conn := rawConn
	if proxy.Scheme == "https" {
		var tc *tls.Config
		if upstreamTLS != nil {
			tc = upstreamTLS.Clone()
		} else {
			tc = &tls.Config{}
		}
		tc.ServerName = proxy.Hostname()
		tlsConn := tls.Client(rawConn, tc)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, nil, err
		}
		conn = tlsConn
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if proxy.User != nil {
		pw, _ := proxy.User.Password()
		tok := base64.StdEncoding.EncodeToString([]byte(proxy.User.Username() + ":" + pw))
		fmt.Fprintf(&hdr, "Proxy-Authorization: Basic %s\r\n", tok)
	}
	hdr.WriteString("\r\n")
	if _, err := io.WriteString(conn, hdr.String()); err != nil {
		conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, nil, fmt.Errorf("upstream proxy CONNECT %s: %s", target, resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, nil
}

func closeHalfWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func writeGuardError(c net.Conn, code int, msg string) {
	status := http.StatusText(code)
	if status == "" {
		status = "Error"
	}
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, status, len(msg), msg)
}
