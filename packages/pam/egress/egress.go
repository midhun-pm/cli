// Package egress implements the outbound HTTP(S) proxy that runs inside a PAM browser
// isolation sandbox. The kiosk browser is pointed at this proxy, which:
//
//   - enforces a per-account allow-list of destination hosts, and
//   - forwards permitted traffic through a pluggable Upstream (directly in local dev, or
//     tunneled through the Infisical gateway in production).
//
// Destination hostnames are always passed to the Upstream by name, never as a
// locally-resolved IP, so DNS resolution happens upstream (gateway-side) and the sandbox
// cannot reach arbitrary resolved addresses.
package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// Upstream dials the ultimate destination on behalf of the sandbox.
type Upstream interface {
	// DialContext connects to host:port. host is a DNS name (resolution happens upstream).
	DialContext(ctx context.Context, host string, port int) (net.Conn, error)
}

// DirectUpstream dials destinations directly from the sandbox. Intended for local dev where
// the target is reachable without a gateway; production uses a gateway-backed Upstream.
type DirectUpstream struct {
	Dialer net.Dialer
}

func (d *DirectUpstream) DialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	return d.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// Config configures the egress proxy.
type Config struct {
	// ListenAddr is the address the proxy listens on (e.g. "127.0.0.1:3128").
	ListenAddr string
	// AllowedHosts is the destination allow-list. Entries may be exact hostnames
	// (e.g. "wiki.internal.corp") or single-label wildcards (e.g. "*.internal.corp").
	// An empty list denies everything (fail closed).
	AllowedHosts []string
	// Upstream forwards permitted connections. Required.
	Upstream Upstream
}

// Server is the egress HTTP(S) proxy.
type Server struct {
	cfg          Config
	allowedHosts []string
	httpServer   *http.Server
	transport    *http.Transport
}

// New validates cfg and constructs a Server.
func New(cfg Config) (*Server, error) {
	if cfg.ListenAddr == "" {
		return nil, errors.New("egress: ListenAddr is required")
	}
	if cfg.Upstream == nil {
		return nil, errors.New("egress: Upstream is required")
	}

	normalized := make([]string, 0, len(cfg.AllowedHosts))
	for _, h := range cfg.AllowedHosts {
		h = normalizeHost(h)
		if h != "" {
			normalized = append(normalized, h)
		}
	}

	s := &Server{
		cfg:          cfg,
		allowedHosts: normalized,
	}

	// Plain-HTTP requests are forwarded through this transport, whose dialer routes every
	// connection through the Upstream (by hostname), so no local DNS/direct egress occurs.
	s.transport = &http.Transport{
		DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			host, port, err := splitHostPort(addr, 80)
			if err != nil {
				return nil, err
			}
			return cfg.Upstream.DialContext(ctx, host, port)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}

	s.httpServer = &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      http.HandlerFunc(s.handle),
		ReadTimeout:  0, // long-lived CONNECT tunnels
		WriteTimeout: 0,
	}

	return s, nil
}

// ListenAndServe blocks serving the proxy until the context is cancelled or an error occurs.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("egress: listen: %w", err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves the proxy on an existing listener (used by tests).
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = s.httpServer.Close()
	}()
	err := s.httpServer.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// IsAllowed reports whether host is permitted by the allow-list.
func (s *Server) IsAllowed(host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	for _, pattern := range s.allowedHosts {
		if hostMatches(pattern, host) {
			return true
		}
	}
	return false
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleHTTP(w, r)
}

// handleConnect tunnels HTTPS (and any TLS) traffic. The proxy never sees plaintext; it only
// gates the destination host and pipes bytes between the browser and the Upstream.
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPort(r.Host, 443)
	if err != nil {
		http.Error(w, "egress: invalid CONNECT target", http.StatusBadRequest)
		return
	}

	if !s.IsAllowed(host) {
		log.Warn().Str("host", host).Msg("egress: blocked CONNECT to non-allowlisted host")
		http.Error(w, "egress: destination not allowed", http.StatusForbidden)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "egress: hijacking not supported", http.StatusInternalServerError)
		return
	}

	upstreamConn, err := s.cfg.Upstream.DialContext(r.Context(), host, port)
	if err != nil {
		log.Error().Err(err).Str("host", host).Msg("egress: upstream dial failed")
		http.Error(w, "egress: upstream dial failed", http.StatusBadGateway)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		upstreamConn.Close()
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		clientConn.Close()
		upstreamConn.Close()
		return
	}

	pipe(clientConn, upstreamConn)
}

// handleHTTP forwards a plain (non-TLS) proxied request to the destination via the Upstream.
func (s *Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	// In proxy mode the request line carries an absolute URL.
	if r.URL.Scheme == "" || r.URL.Host == "" {
		http.Error(w, "egress: proxy requests must use an absolute URL", http.StatusBadRequest)
		return
	}

	if !s.IsAllowed(r.URL.Hostname()) {
		log.Warn().Str("host", r.URL.Hostname()).Msg("egress: blocked request to non-allowlisted host")
		http.Error(w, "egress: destination not allowed", http.StatusForbidden)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	removeHopByHopHeaders(outReq.Header)

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		log.Error().Err(err).Str("host", r.URL.Hostname()).Msg("egress: failed to reach destination")
		http.Error(w, "egress: failed to reach destination", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	removeHopByHopHeaders(resp.Header)
	for k, values := range resp.Header {
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// pipe copies bytes bidirectionally between the client and upstream connections until either
// side closes, then tears both down.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		// Unblock the other direction by closing both ends.
		_ = a.Close()
		_ = b.Close()
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimSuffix(h, ".")
	// Tolerate an accidental "host:port".
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// hostMatches reports whether host satisfies pattern. pattern is an exact host or a
// single wildcard label prefix ("*.example.com" matches "a.example.com" but not "example.com").
func hostMatches(pattern, host string) bool {
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return pattern == host
}

func splitHostPort(addr string, defaultPort int) (string, int, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		// No port present; treat the whole string as the host.
		return normalizeHost(addr), defaultPort, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("egress: invalid port %q", portStr)
	}
	return normalizeHost(host), port, nil
}

// Hop-by-hop headers must not be forwarded by a proxy (RFC 7230 §6.1).
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopByHopHeaders(h http.Header) {
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}
