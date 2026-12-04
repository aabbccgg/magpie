package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/yetone/magpie/internal/egress"
	"github.com/yetone/magpie/internal/provider"
	"github.com/yetone/magpie/internal/settings"
	"github.com/yetone/magpie/internal/testenv"
)

func resetClaudeGuards(t *testing.T) {
	t.Helper()
	claudeGuardsMu.Lock()
	was := claudeGuards
	claudeGuards = map[string]string{}
	claudeGuardsMu.Unlock()
	t.Cleanup(func() {
		claudeGuardsMu.Lock()
		claudeGuards = was
		claudeGuardsMu.Unlock()
	})
}

func TestClaudeWebFetchEnabledWithGuardOnClientSearch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for Claude Code")
	}
	fresh(t)
	resetClaudeGuards(t)
	st := settings.Load()
	st.SearchAll = false
	if err := settings.Save(st); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	ownOut := filepath.Join(dir, "got-own")
	setOut := filepath.Join(dir, "got-settings")
	proxyOut := filepath.Join(dir, "got-proxy")
	noProxyOut := filepath.Join(dir, "got-noproxy")
	script := `#!/bin/sh
own=""
cfg=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tools) own="$2"; shift 2 ;;
    --settings) cfg="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s' "$own" > "` + ownOut + `"
printf '%s' "$cfg" > "` + setOut + `"
printf '%s' "${HTTPS_PROXY-unset}" > "` + proxyOut + `"
printf '%s' "${NO_PROXY-unset}" > "` + noProxyOut + `"
read -r _
echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"m","model":"claude-sonnet-5","usage":{"input_tokens":1}}}}'
echo '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}}'
echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}}'
echo '{"type":"stream_event","event":{"type":"message_stop"}}'
echo '{"type":"result","subtype":"success","is_error":false,"result":""}'
`
	testenv.Program(t, filepath.Join(dir, "claude"), script)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NO_PROXY", "localhost,127.0.0.1,10.0.0.0/8")
	runsEndWithTest(t, dir)

	srv := New()
	t.Cleanup(srv.subscription.abortAll)
	p := provider.Provider{ID: "claude", Account: &provider.Account{Agent: "claude", User: "u"}}

	post := func(ctx context.Context, body string) (own, cfg, httpsProxy, noProxy string) {
		t.Helper()
		for _, f := range []string{ownOut, setOut, proxyOut, noProxyOut} {
			_ = os.Remove(f)
		}
		rec := httptest.NewRecorder()
		var u Usage
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
		if code, msg := srv.serveClaudeSubscription(rec, req, provider.Anthropic, p, "claude-sonnet-5", []byte(body), &u); code != 200 {
			t.Fatalf("%d %s", code, msg)
		}
		bOwn, _ := os.ReadFile(ownOut)
		bCfg, _ := os.ReadFile(setOut)
		bPrx, _ := os.ReadFile(proxyOut)
		bNP, _ := os.ReadFile(noProxyOut)
		return string(bOwn), string(bCfg), string(bPrx), string(bNP)
	}

	// 1. Client offers web search (Kelivo-style), no client fetch tool: WebSearch,WebFetch + hook + loopback guard proxy + empty NO_PROXY.
	own, cfg, httpsProxy, noProxy := post(context.Background(),
		`{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"read go.dev"}]}`)
	if own != "WebSearch,WebFetch" {
		t.Fatalf("client search: --tools=%q, want %q", own, "WebSearch,WebFetch")
	}
	if !strings.Contains(cfg, `"PreToolUse"`) || !strings.Contains(cfg, ClaudeWebFetchGuardCommand) {
		t.Fatalf("client search: --settings missing WebFetch hook: %s", cfg)
	}
	if !strings.HasPrefix(httpsProxy, "http://127.0.0.1:") || noProxy != "" {
		t.Fatalf("client search: HTTPS_PROXY=%q NO_PROXY=%q", httpsProxy, noProxy)
	}

	// 2. Server-side hosted web_fetch_20250910 (no input_schema) is not a client-executed tool: built-in WebFetch stays on.
	own, _, _, _ = post(context.Background(),
		`{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"},{"type":"web_fetch_20250910","name":"web_fetch"}],"messages":[{"role":"user","content":"read go.dev"}]}`)
	if own != "WebSearch,WebFetch" {
		t.Fatalf("hosted web_fetch_20250910: --tools=%q, want %q", own, "WebSearch,WebFetch")
	}

	// 3. Client declares its own fetch tools (including defer_loading): only WebFetch is turned off, WebSearch stays on.
	for _, toolJSON := range []string{
		`{"name":"web_fetch","input_schema":{"type":"object"}}`,
		`{"name":"WebFetch","input_schema":{"type":"object"},"defer_loading":true}`,
		`{"name":"fetch_url","input_schema":{"type":"object"}}`,
		`{"name":"read_url","input_schema":{"type":"object"}}`,
	} {
		own, cfg, _, _ = post(context.Background(),
			`{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"},`+toolJSON+`],"messages":[{"role":"user","content":"read go.dev"}]}`)
		if own != "WebSearch" || strings.Contains(cfg, `"PreToolUse"`) {
			t.Fatalf("client tool %s: --tools=%q settings=%s", toolJSON, own, cfg)
		}
	}

	// 4. Client inline deferred tool_addition naming WebFetch (anthropic_shapes): WebFetch stays off, WebSearch stays on.
	own, _, _, _ = post(context.Background(),
		`{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"},{"name":"ToolSearch","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"WebFetch","input_schema":{"type":"object"}}}},{"type":"text","text":"read go.dev"}]}]}`)
	if own != "WebSearch" {
		t.Fatalf("deferred WebFetch tool_addition: --tools=%q, want WebSearch", own)
	}

	// 5. Mentioning "WebFetch" in plain message text alongside ToolSearch without declaring it does NOT turn off built-in WebFetch.
	own, _, _, _ = post(context.Background(),
		`{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"},{"name":"ToolSearch","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"Tell me about\nWebFetch\nin plain words"}]}`)
	if own != "WebSearch,WebFetch" {
		t.Fatalf("plain text WebFetch mention: --tools=%q, want WebSearch,WebFetch", own)
	}

	// 6. Magpie's searcher sub-request on behalf of another model: only WebSearch, no WebFetch.
	own, _, _, _ = post(context.WithValue(context.Background(), searchingKey{}, true),
		`{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"search go"}]}`)
	if own != "WebSearch" {
		t.Fatalf("searcher sub-request: --tools=%q, want WebSearch", own)
	}
}

func TestClaudeWebFetchGuardListenerFailureFallsBackAndReusesRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for Claude Code")
	}
	fresh(t)
	resetClaudeGuards(t)
	wasListen := listenClaudeGuard
	listenClaudeGuard = func() (net.Listener, error) {
		return nil, errors.New("socket table full")
	}
	t.Cleanup(func() { listenClaudeGuard = wasListen })

	dir := t.TempDir()
	ownOut := filepath.Join(dir, "got-own")
	setOut := filepath.Join(dir, "got-settings")
	noProxyOut := filepath.Join(dir, "got-noproxy")
	startsDir := filepath.Join(dir, "starts")
	if err := os.MkdirAll(startsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
own=""
cfg=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tools) own="$2"; shift 2 ;;
    --settings) cfg="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s' "$own" > "` + ownOut + `"
printf '%s' "$cfg" > "` + setOut + `"
printf '%s' "${NO_PROXY-unset}" > "` + noProxyOut + `"
touch "` + startsDir + `/$$"
n=0
while IFS= read -r _; do
  n=$((n + 1))
  echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"m'"$n"'","model":"claude-sonnet-5","usage":{"input_tokens":1}}}}'
  echo '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"fallback '"$n"'"}}}'
  echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}}'
  echo '{"type":"stream_event","event":{"type":"message_stop"}}'
  echo '{"type":"result","subtype":"success","is_error":false,"result":""}'
done
`
	testenv.Program(t, filepath.Join(dir, "claude"), script)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NO_PROXY", "localhost")
	runsEndWithTest(t, dir)

	srv := New()
	t.Cleanup(srv.subscription.abortAll)
	p := provider.Provider{ID: "claude", Account: &provider.Account{Agent: "claude", User: "u"}}

	const turn1 = `{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"},{"name":"ping","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"latest go?"}]}`
	rec1 := httptest.NewRecorder()
	var u1 Usage
	if code, msg := srv.serveClaudeSubscription(rec1, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(turn1)), provider.Anthropic, p, "claude-sonnet-5", []byte(turn1), &u1); code != 200 {
		t.Fatalf("fallback turn 1 failed: %d %s", code, msg)
	}
	bOwn, _ := os.ReadFile(ownOut)
	bCfg, _ := os.ReadFile(setOut)
	bNP, _ := os.ReadFile(noProxyOut)
	if string(bOwn) != "WebSearch" || strings.Contains(string(bCfg), `"PreToolUse"`) || string(bNP) != "localhost" {
		t.Fatalf("fallback state: --tools=%q settings=%s NO_PROXY=%q", string(bOwn), string(bCfg), string(bNP))
	}

	// Second turn in the same conversation must find and reuse the parked degraded run, not spawn a second process.
	const turn2 = `{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"},{"name":"ping","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"latest go?"},{"role":"assistant","content":"fallback 1"},{"role":"user","content":"and next?"}]}`
	rec2 := httptest.NewRecorder()
	var u2 Usage
	if code, msg := srv.serveClaudeSubscription(rec2, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(turn2)), provider.Anthropic, p, "claude-sonnet-5", []byte(turn2), &u2); code != 200 {
		t.Fatalf("fallback turn 2 failed: %d %s", code, msg)
	}
	if !strings.Contains(rec2.Body.String(), "fallback 2") {
		t.Fatalf("turn 2 did not resume same process: %s", rec2.Body.String())
	}
	entries, err := os.ReadDir(startsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("degraded conversation spawned %d processes across 2 turns, want 1", len(entries))
	}
}

func TestClaudeWebFetchEgressHoldBeforeStart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for Claude Code")
	}
	fresh(t)
	resetClaudeGuards(t)
	regionLookedUp(t, "CN")
	st := settings.Load()
	st.ClaudeRegionHold = true
	if err := settings.Save(st); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = settings.Save(settings.Settings{}) })

	var guardTried, cliRan atomic.Int32
	wasListen := listenClaudeGuard
	listenClaudeGuard = func() (net.Listener, error) {
		guardTried.Add(1)
		return wasListen()
	}
	t.Cleanup(func() { listenClaudeGuard = wasListen })

	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	testenv.Program(t, filepath.Join(dir, "claude"), "#!/bin/sh\ntouch \""+marker+"\"\nexit 1\n")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	runsEndWithTest(t, dir)

	srv := New()
	t.Cleanup(srv.subscription.abortAll)
	p := provider.Provider{ID: "claude", Account: &provider.Account{Agent: "claude", User: "u"}}
	const body = `{"model":"claude-sonnet-5","max_tokens":100,"stream":false,"tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"hi"}]}`
	rec := httptest.NewRecorder()
	var u Usage
	code, msg := srv.serveClaudeSubscription(rec, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)), provider.Anthropic, p, "claude-sonnet-5", []byte(body), &u)
	if _, err := os.Stat(marker); err == nil {
		cliRan.Add(1)
	}
	if code == 200 || !strings.Contains(msg, egress.HeldWords) || guardTried.Load() != 0 || cliRan.Load() != 0 {
		t.Fatalf("egress.Hold: code=%d msg=%q guardTried=%d cliRan=%d", code, msg, guardTried.Load(), cliRan.Load())
	}
}

func TestClaudeWebFetchReuseKeysIncludeWebFetch(t *testing.T) {
	msgs := []Message{
		{Role: "user", Parts: []Part{{Kind: Text, Text: "hello"}}},
		{Role: "assistant", Parts: []Part{{Kind: Text, Text: "world"}}},
	}
	a := &Request{Model: "claude-sonnet-5", WebSearch: true, webFetch: false, Messages: msgs}
	b := &Request{Model: "claude-sonnet-5", WebSearch: true, webFetch: true, Messages: msgs}
	if turnKey("owner", a, msgs) == turnKey("owner", b, msgs) {
		t.Fatal("turnKey ignores webFetch")
	}
	if newLooseTurn("owner", a, msgs, false).key == newLooseTurn("owner", b, msgs, false).key {
		t.Fatal("newLooseTurn key ignores webFetch")
	}
	if newLooseTurn("owner", a, msgs, false).settings == newLooseTurn("owner", b, msgs, false).settings {
		t.Fatal("newLooseTurn settings ignores webFetch")
	}
}

func TestClaudeWebFetchHookQuotingWithSpacesAndCheck(t *testing.T) {
	if got := claudeWebFetchHookCommand(`C:\Program Files\Magpie App\magpie.exe`, "windows"); got != `'C:/Program Files/Magpie App/magpie.exe' claude-webfetch-guard` {
		t.Fatalf("windows hook command = %q", got)
	}

	fresh(t)
	resolveTo(t, map[string]string{
		"public.example":  "93.184.216.34",
		"private.example": "127.0.0.1",
		"lan.example":     "192.168.1.50",
		"fakeip.example":  "198.18.0.7",
	})
	st := settings.Load()
	st.FetchPrivate = []string{"allowed-internal.example:8443"}
	if err := settings.Save(st); err != nil {
		t.Fatal(err)
	}
	resolveTo(t, map[string]string{
		"public.example":           "93.184.216.34",
		"private.example":          "127.0.0.1",
		"lan.example":              "192.168.1.50",
		"fakeip.example":           "198.18.0.7",
		"allowed-internal.example": "10.10.0.5",
	})

	for _, allowedURL := range []string{
		"https://public.example/docs",
		"https://fakeip.example/docs",
		"https://allowed-internal.example:8443/api",
	} {
		in := fmt.Sprintf(`{"tool_name":"WebFetch","tool_input":{"url":%q}}`, allowedURL)
		if err := CheckClaudeWebFetchHook(strings.NewReader(in)); err != nil {
			t.Fatalf("CheckClaudeWebFetchHook(%s) = %v, want nil", allowedURL, err)
		}
	}
	for _, blocked := range []string{
		`{"tool_name":"WebFetch","tool_input":{"url":"https://127.0.0.1:8080/secret"}}`,
		`{"tool_name":"WebFetch","tool_input":{"url":"https://169.254.169.254/latest/meta-data"}}`,
		`{"tool_name":"WebFetch","tool_input":{"url":"https://172.21.0.2/admin"}}`,
		`{"tool_name":"WebFetch","tool_input":{"url":"https://private.example/"}}`,
		`{"tool_name":"WebFetch","tool_input":{"url":"https://lan.example/"}}`,
		`{"tool_name":"WebFetch","tool_input":{"url":"https://allowed-internal.example:9443/api"}}`,
		`{"tool_name":"WebFetch","tool_input":{"url":"file:///etc/passwd"}}`,
		`{"tool_name":"WebFetch","tool_input":{}}`,
		`{not-json`,
	} {
		if err := CheckClaudeWebFetchHook(strings.NewReader(blocked)); err == nil {
			t.Fatalf("CheckClaudeWebFetchHook(%s) = nil, want error", blocked)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	spacedDir := filepath.Join(t.TempDir(), "Magpie Dir With Spaces", "sub'quote")
	if err := os.MkdirAll(spacedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeExe := filepath.Join(spacedDir, "magpie")
	outFile := filepath.Join(spacedDir, "arg.txt")
	script := "#!/bin/sh\nprintf '%s' \"$1\" > \"" + outFile + "\"\ncat >/dev/null\nexit 2\n"
	if err := os.WriteFile(fakeExe, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	hookCmd := claudeWebFetchHookCommand(fakeExe, "linux")
	cmd := exec.Command("/bin/sh", "-c", hookCmd)
	cmd.Stdin = strings.NewReader(`{"tool_name":"WebFetch","tool_input":{"url":"https://127.0.0.1/"}}`)
	err := cmd.Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("spaced exe hook exit = %v, want exit code 2 (cmd=%s)", err, hookCmd)
	}
	gotArg, _ := os.ReadFile(outFile)
	if string(gotArg) != ClaudeWebFetchGuardCommand {
		t.Fatalf("spaced exe arg = %q, want %q", string(gotArg), ClaudeWebFetchGuardCommand)
	}
}

func TestClaudeWebFetchGuardProxyEgressAndRedirects(t *testing.T) {
	fresh(t)
	resetClaudeGuards(t)

	secretSrv, secretHits := secret(t, "TOP_SECRET")
	secretURL, _ := url.Parse(secretSrv.URL)
	_, secretPort, _ := net.SplitHostPort(secretURL.Host)

	var rebindStep atomic.Int32
	var publicServer *httptest.Server
	publicServer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross-302":
			http.Redirect(w, r, "https://127.0.0.1:"+secretPort+"/secret", http.StatusFound)
		case "/same-302":
			rebindStep.Store(1)
			http.Redirect(w, r, "/internal", http.StatusFound)
		case "/internal":
			secretHits.Add(1)
			io.WriteString(w, "REBOUND_SECRET")
		default:
			io.WriteString(w, "PUBLIC_OK")
		}
	}))
	t.Cleanup(publicServer.Close)

	wasLookup := lookupIP
	lookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "public.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		case "rebind.example":
			if rebindStep.Load() == 0 {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "private.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.8")}, nil
		}
		return nil, fmt.Errorf("unexpected lookup %s", host)
	}
	t.Cleanup(func() { lookupIP = wasLookup })

	dialled := tun(t, publicServer)

	guardAddr, err := claudeGuardProxy("direct")
	if err != nil {
		t.Fatal(err)
	}
	guardURL, _ := url.Parse(guardAddr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(guardURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
	}

	// 1. Public HTTPS works and dials pinned IP 93.184.216.34:443.
	resp, err := client.Get("https://public.example/ok")
	if err != nil {
		t.Fatalf("public HTTPS failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "PUBLIC_OK" {
		t.Fatalf("public HTTPS body = %q", string(body))
	}
	if got := dialled(); len(got) == 0 || got[0] != "93.184.216.34:443" {
		t.Fatalf("dialled = %v, want [93.184.216.34:443]", got)
	}

	// 2. Direct private IPs and private-resolving domains are blocked before dialling.
	for _, bad := range []string{
		"https://127.0.0.1:" + secretPort + "/secret",
		"https://169.254.169.254/latest/meta-data",
		"https://172.21.0.2/internal",
		"https://private.example/secret",
		"http://127.0.0.1:" + secretPort + "/secret",
	} {
		if r, err := client.Get(bad); err == nil {
			r.Body.Close()
			if r.StatusCode != http.StatusForbidden {
				t.Fatalf("expected 403 or error for %s, got %d", bad, r.StatusCode)
			}
		}
	}
	if secretHits.Load() != 0 {
		t.Fatalf("secret server received %d hits", secretHits.Load())
	}

	// 3. Cross-host 302 from public.example to https://127.0.0.1:<port>/secret is blocked on second hop.
	if _, err := client.Get("https://public.example/cross-302"); err == nil {
		t.Fatal("cross-host 302 to 127.0.0.1 succeeded")
	}
	if secretHits.Load() != 0 {
		t.Fatalf("cross-host 302 hit secret server %d times", secretHits.Load())
	}

	// 4. Same-host 302 where rebind.example flips from 93.184.216.34 to 127.0.0.1 on the redirect hop is blocked.
	if _, err := client.Get("https://rebind.example/same-302"); err == nil {
		t.Fatal("same-host 302 DNS rebinding to 127.0.0.1 succeeded")
	}
	if secretHits.Load() != 0 {
		t.Fatalf("same-host 302 hit internal handler %d times", secretHits.Load())
	}
}

func startSOCKS5Recorder(t *testing.T, forwardAddr string) (string, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				ver, err := r.ReadByte()
				if err != nil || ver != 5 {
					return
				}
				nm, _ := r.ReadByte()
				_, _ = io.CopyN(io.Discard, r, int64(nm))
				_, _ = c.Write([]byte{5, 0})
				var hdr [4]byte
				if _, err := io.ReadFull(r, hdr[:]); err != nil {
					return
				}
				var host string
				var atyp string
				switch hdr[3] {
				case 1:
					var ip4 [4]byte
					_, _ = io.ReadFull(r, ip4[:])
					host = net.IP(ip4[:]).String()
					atyp = "ip4"
				case 3:
					n, _ := r.ReadByte()
					b := make([]byte, n)
					_, _ = io.ReadFull(r, b)
					host = string(b)
					atyp = "domain"
				case 4:
					var ip6 [16]byte
					_, _ = io.ReadFull(r, ip6[:])
					host = net.IP(ip6[:]).String()
					atyp = "ip6"
				}
				var portBuf [2]byte
				_, _ = io.ReadFull(r, portBuf[:])
				port := binary.BigEndian.Uint16(portBuf[:])
				mu.Lock()
				got = append(got, fmt.Sprintf("%s:%s:%d", atyp, host, port))
				mu.Unlock()
				up, err := net.Dial("tcp", forwardAddr)
				if err != nil {
					_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go io.Copy(up, r)
				_, _ = io.Copy(c, up)
			}(c)
		}
	}()
	return "socks5://" + ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func TestClaudeWebFetchGuardAnthropicPort443AndPublicCheck(t *testing.T) {
	fresh(t)
	resetClaudeGuards(t)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "OK")
	}))
	t.Cleanup(upstream.Close)

	socksURL, recorded := startSOCKS5Recorder(t, upstream.Listener.Addr().String())
	guardAddr, err := claudeGuardProxy(socksURL)
	if err != nil {
		t.Fatal(err)
	}
	guardURL, _ := url.Parse(guardAddr)
	proxiedClient := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(guardURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
	}

	var dnsFails atomic.Bool
	var poisonAnthropic atomic.Bool
	wasLookup := lookupIP
	lookupIP = func(_ context.Context, host string) ([]netip.Addr, error) {
		if dnsFails.Load() {
			return nil, errors.New("no such host: " + host)
		}
		switch host {
		case "api.anthropic.com":
			if poisonAnthropic.Load() {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("160.79.104.10")}, nil
		case "example.com":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, fmt.Errorf("unexpected host %s", host)
	}
	t.Cleanup(func() { lookupIP = wasLookup })

	// 1. With an upstream proxy and local lookupIP failing, Anthropic 443 STILL connects by domain name,
	// while non-Anthropic hosts and non-443 Anthropic ports are rejected.
	dnsFails.Store(true)
	if resp, err := proxiedClient.Get("https://api.anthropic.com/v1/messages"); err != nil {
		t.Fatalf("api.anthropic.com:443 with upstream proxy and failing local DNS: %v", err)
	} else {
		resp.Body.Close()
	}
	if _, err := proxiedClient.Get("https://example.com/"); err == nil {
		t.Fatal("non-Anthropic example.com succeeded despite failing lookupIP")
	}
	if _, err := proxiedClient.Get("https://api.anthropic.com:8443/v1/messages"); err == nil {
		t.Fatal("api.anthropic.com:8443 succeeded despite failing lookupIP")
	}

	// 2. When local DNS resolves, non-Anthropic over SOCKS5 sends pinned IP, and non-443 Anthropic sends pinned IP.
	dnsFails.Store(false)
	if resp, err := proxiedClient.Get("https://example.com/"); err != nil {
		t.Fatalf("example.com over SOCKS5: %v", err)
	} else {
		resp.Body.Close()
	}
	if resp, err := proxiedClient.Get("https://api.anthropic.com:8443/v1/messages"); err != nil {
		t.Fatalf("api.anthropic.com:8443 over SOCKS5: %v", err)
	} else {
		resp.Body.Close()
	}

	got := recorded()
	want := []string{
		"domain:api.anthropic.com:443",
		"ip4:93.184.216.34:443",
		"ip4:160.79.104.10:8443",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("SOCKS5 recorded = %v, want %v", got, want)
	}

	// 3. When proxy == nil ("direct"), Anthropic 443 still resolves, validates public ranges, and pins the IP.
	dialled := tun(t, upstream)
	directGuard, err := claudeGuardProxy("direct")
	if err != nil {
		t.Fatal(err)
	}
	directGuardURL, _ := url.Parse(directGuard)
	directClient := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(directGuardURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
	}
	if resp, err := directClient.Get("https://api.anthropic.com/v1/messages"); err != nil {
		t.Fatalf("direct api.anthropic.com:443 with public IP: %v", err)
	} else {
		resp.Body.Close()
	}
	if d := dialled(); len(d) == 0 || d[0] != "160.79.104.10:443" {
		t.Fatalf("direct api.anthropic.com dialled = %v, want [160.79.104.10:443]", d)
	}
	poisonAnthropic.Store(true)
	if _, err := directClient.Get("https://api.anthropic.com/v1/messages"); err == nil {
		t.Fatal("direct poisoned api.anthropic.com:443 -> 127.0.0.1 was not rejected")
	}
}

func TestClaudeWebFetchGuardPortCollisionWithResolvedProxy(t *testing.T) {
	fresh(t)
	resetClaudeGuards(t)

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	collidingPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	st := settings.Load()
	st.Proxy = fmt.Sprintf("http://127.0.0.1:%d", collidingPort)
	if err := settings.Save(st); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	wasListen := listenClaudeGuard
	listenClaudeGuard = func() (net.Listener, error) {
		if calls.Add(1) == 1 {
			if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", collidingPort)); err == nil {
				return ln, nil
			}
		}
		return wasListen()
	}
	t.Cleanup(func() { listenClaudeGuard = wasListen })

	// choice is "" (follows global settings.Proxy); resolvedUpstreamProxy must still spot the port collision.
	addr, err := claudeGuardProxy("")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(addr)
	if u.Port() == fmt.Sprintf("%d", collidingPort) {
		t.Fatalf("guard proxy bound to colliding upstream proxy port %d", collidingPort)
	}
}
