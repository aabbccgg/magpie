package cli

import (
	"os"
	"testing"
)

// What an agent starts for each session or message (the image MCP, Claude
// Code's MCP helper, the status line) never runs the start-up moves, which
// list every provider and account and so start the plugin host and ask
// claude, cursor-agent and devin who is signed in (#3318).
func TestSessionCommandsSkipStartUp(t *testing.T) {
	ran := 0
	was := startUp
	startUp = func() { ran++ }
	t.Cleanup(func() { startUp = was })
	t.Setenv("MAGPIE_ADDR", "127.0.0.1:1")
	t.Setenv("MAGPIE_MCP_CALLBACK", "")
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	stdin := os.Stdin
	os.Stdin = null
	t.Cleanup(func() { os.Stdin = stdin })
	for _, args := range [][]string{
		{"mcp", "image"},
		{"mcp", "nope"},
		{"claude-mcp-helper"},
		{"claude-webfetch-guard"},
		{"statusline"},
	} {
		_ = run(args)
		if ran != 0 {
			t.Fatalf("%v ran the start-up moves", args)
		}
	}
	// nor do the version and the notices, which read no file: the moves
	// read the providers, which started a plugin host beside the running
	// gateway's and left it behind (#7146)
	for _, args := range [][]string{{"version"}, {"--version"}, {"-v"}, {"licenses"}} {
		if _, err := printed(t, func() error { return run(args) }); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if ran != 0 {
			t.Fatalf("%v ran the start-up moves", args)
		}
	}
	// and a command that reads the files still has them brought up first
	_ = run([]string{"groups"})
	if ran != 1 {
		t.Fatalf("groups: start-up ran %d times, want 1", ran)
	}
}

func TestClaudeWebFetchGuardCommandExits2OnBlockedURL(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString(`{"tool_name":"WebFetch","tool_input":{"url":"https://127.0.0.1:8080/secret"}}`)
	_ = w.Close()
	defer r.Close()
	stdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = stdin })

	err = run([]string{"claude-webfetch-guard"})
	var ee exitError
	if err == nil || ee == (exitError{}) && func() bool {
		ok := false
		if e, is := err.(exitError); is {
			ee, ok = e, true
		}
		return !ok
	}() || ee.code != 2 {
		t.Fatalf("claude-webfetch-guard on loopback URL: err=%T %v, want exitError{code: 2}", err, err)
	}
}
