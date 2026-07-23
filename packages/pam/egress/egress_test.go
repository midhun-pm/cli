package egress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockUpstream records the (host, port) it was asked to dial and connects to a fixed backend
// address, letting tests assert that destinations are passed by hostname (not resolved IP).
type mockUpstream struct {
	mu         sync.Mutex
	dialedHost string
	dialedPort int
	backend    string // real addr the mock actually connects to
	err        error
}

func (m *mockUpstream) DialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	m.mu.Lock()
	m.dialedHost = host
	m.dialedPort = port
	m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", m.backend)
}

func (m *mockUpstream) lastDial() (string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dialedHost, m.dialedPort
}

func startProxy(t *testing.T, cfg Config) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cfg.ListenAddr = ln.Addr().String()
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String(), cancel
}

func TestIsAllowed(t *testing.T) {
	srv, err := New(Config{
		ListenAddr:   "127.0.0.1:0",
		Upstream:     &DirectUpstream{},
		AllowedHosts: []string{"wiki.internal.corp", "*.apps.internal.corp"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	cases := []struct {
		host string
		want bool
	}{
		{"wiki.internal.corp", true},
		{"WIKI.INTERNAL.CORP", true},  // case-insensitive
		{"wiki.internal.corp.", true}, // trailing dot tolerated
		{"foo.apps.internal.corp", true},
		{"apps.internal.corp", false}, // wildcard needs a label
		{"evil.com", false},
		{"", false},
	}
	for _, c := range cases {
		if got := srv.IsAllowed(c.host); got != c.want {
			t.Errorf("IsAllowed(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestEmptyAllowlistDeniesAll(t *testing.T) {
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", Upstream: &DirectUpstream{}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv.IsAllowed("anything.internal.corp") {
		t.Fatal("empty allow-list should fail closed (deny all)")
	}
}

func TestHTTPForwardAllowed(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from %s", r.Host)
	}))
	defer backend.Close()

	up := &mockUpstream{backend: strings.TrimPrefix(backend.URL, "http://")}
	proxyAddr, cancel := startProxy(t, Config{
		Upstream:     up,
		AllowedHosts: []string{"wiki.internal.corp"},
	})
	defer cancel()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	resp, err := client.Get("http://wiki.internal.corp/page")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), "hello from wiki.internal.corp") {
		t.Fatalf("unexpected body: %q", string(body))
	}
	// The destination must be handed to the upstream by name (DNS resolved upstream).
	if host, port := up.lastDial(); host != "wiki.internal.corp" || port != 80 {
		t.Fatalf("upstream dialed %s:%d, want wiki.internal.corp:80", host, port)
	}
}

func TestHTTPForwardDenied(t *testing.T) {
	up := &mockUpstream{}
	proxyAddr, cancel := startProxy(t, Config{
		Upstream:     up,
		AllowedHosts: []string{"wiki.internal.corp"},
	})
	defer cancel()

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	resp, err := client.Get("http://evil.com/")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if host, _ := up.lastDial(); host != "" {
		t.Fatalf("upstream should not have been dialed, got %q", host)
	}
}

func TestConnectTunnelAllowed(t *testing.T) {
	// A TCP echo backend stands in for an HTTPS origin behind the tunnel.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c) }()
		}
	}()

	up := &mockUpstream{backend: echoLn.Addr().String()}
	proxyAddr, cancel := startProxy(t, Config{
		Upstream:     up,
		AllowedHosts: []string{"secure.internal.corp"},
	})
	defer cancel()

	raw, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()

	fmt.Fprintf(raw, "CONNECT secure.internal.corp:443 HTTP/1.1\r\nHost: secure.internal.corp:443\r\n\r\n")
	br := bufio.NewReader(raw)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT status = %q, want 200", statusLine)
	}
	// Consume the blank line terminating the response headers.
	if _, err := br.ReadString('\n'); err != nil {
		t.Fatalf("read header terminator: %v", err)
	}

	// Bytes now flow straight through to the echo backend.
	if _, err := raw.Write([]byte("ping")); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("tunnel echo = %q, want ping", string(buf))
	}
	if host, port := up.lastDial(); host != "secure.internal.corp" || port != 443 {
		t.Fatalf("upstream dialed %s:%d, want secure.internal.corp:443", host, port)
	}
}

func TestConnectTunnelDenied(t *testing.T) {
	up := &mockUpstream{}
	proxyAddr, cancel := startProxy(t, Config{
		Upstream:     up,
		AllowedHosts: []string{"secure.internal.corp"},
	})
	defer cancel()

	raw, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()

	fmt.Fprintf(raw, "CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n")
	br := bufio.NewReader(raw)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("CONNECT status = %q, want 403", statusLine)
	}
	if host, _ := up.lastDial(); host != "" {
		t.Fatalf("upstream should not have been dialed, got %q", host)
	}
}
