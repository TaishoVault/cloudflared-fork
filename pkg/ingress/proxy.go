package ingress

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"quick-tunnel/pkg/connection"
)

// HTTPProxy handles HTTP requests and forwards them to local services
type HTTPProxy struct {
	localURL *url.URL
	client   *http.Client
	log      *zerolog.Logger
}

// NewHTTPProxy creates a new HTTP proxy for the given local URL
func NewHTTPProxy(localURL string, log *zerolog.Logger) (*HTTPProxy, error) {
	parsedURL, err := url.Parse(localURL)
	if err != nil {
		return nil, fmt.Errorf("invalid local URL: %v", err)
	}

	// Default to HTTP if no scheme is provided
	if parsedURL.Scheme == "" {
		parsedURL.Scheme = "http"
	}

	// Default to localhost if no host is provided
	if parsedURL.Host == "" {
		if parsedURL.Path != "" {
			// If path looks like a port number, treat it as host:port
			if port, err := strconv.Atoi(strings.TrimPrefix(parsedURL.Path, "/")); err == nil && port > 0 && port < 65536 {
				parsedURL.Host = fmt.Sprintf("localhost:%d", port)
				parsedURL.Path = ""
			} else {
				parsedURL.Host = "localhost"
			}
		} else {
			parsedURL.Host = "localhost"
		}
	}

	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}

	return &HTTPProxy{
		localURL: parsedURL,
		client:   client,
		log:      log,
	}, nil
}

// ProxyHTTP handles HTTP requests from the tunnel
func (p *HTTPProxy) ProxyHTTP(w connection.ResponseWriter, req *http.Request, isWebsocket bool) error {
	// Create a new request to the local service
	localReq := req.Clone(req.Context())
	localReq.URL.Scheme = p.localURL.Scheme
	localReq.URL.Host = p.localURL.Host
	
	// Preserve the original path but prepend the local URL path if it exists
	if p.localURL.Path != "" && p.localURL.Path != "/" {
		localReq.URL.Path = strings.TrimSuffix(p.localURL.Path, "/") + localReq.URL.Path
	}

	// Add forwarded headers
	localReq.Header.Set("X-Forwarded-For", req.RemoteAddr)
	localReq.Header.Set("X-Forwarded-Proto", "https")
	localReq.Header.Set("X-Forwarded-Host", req.Host)

	p.log.Debug().
		Str("method", req.Method).
		Str("url", localReq.URL.String()).
		Str("remote", req.RemoteAddr).
		Msg("Proxying HTTP request")

	// Handle WebSocket upgrade
	if isWebsocket {
		return p.proxyWebSocket(w, localReq)
	}

	// Make the request to the local service
	resp, err := p.client.Do(localReq)
	if err != nil {
		p.log.Error().Err(err).Msg("Failed to proxy request to local service")
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte("Bad Gateway: " + err.Error()))
		return err
	}
	defer resp.Body.Close()

	// Copy response headers
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	// Write response status
	if err := w.WriteRespHeaders(resp.StatusCode, resp.Header); err != nil {
		return err
	}

	// Copy response body
	_, err = io.Copy(w, resp.Body)
	return err
}

// ProxyTCP handles TCP connections from the tunnel
func (p *HTTPProxy) ProxyTCP(ctx context.Context, rwa connection.ReadWriteAcker, req *connection.TCPRequest) error {
	// For TCP, we connect directly to the configured host:port
	dest := p.localURL.Host
	if p.localURL.Port() == "" {
		// Default port based on scheme
		switch p.localURL.Scheme {
		case "https":
			dest += ":443"
		case "http":
			dest += ":80"
		default:
			dest += ":80"
		}
	}

	p.log.Debug().
		Str("dest", dest).
		Str("cfRay", req.CFRay).
		Msg("Proxying TCP connection")

	// Connect to the local service
	conn, err := net.DialTimeout("tcp", dest, 10*time.Second)
	if err != nil {
		p.log.Error().Err(err).Str("dest", dest).Msg("Failed to connect to local service")
		return err
	}
	defer conn.Close()

	// Acknowledge the connection
	if err := rwa.AckConnection(""); err != nil {
		return err
	}

	// Start bidirectional copy
	errCh := make(chan error, 2)

	go func() {
		_, err := io.Copy(conn, rwa)
		errCh <- err
	}()

	go func() {
		_, err := io.Copy(rwa, conn)
		errCh <- err
	}()

	// Wait for either direction to complete or error
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// proxyWebSocket handles WebSocket upgrade and proxying
func (p *HTTPProxy) proxyWebSocket(w connection.ResponseWriter, req *http.Request) error {
	// This is a simplified WebSocket proxy implementation
	// In a full implementation, you'd want to use a proper WebSocket library
	
	// For now, we'll treat it as a regular HTTP request
	// A proper implementation would handle the WebSocket upgrade protocol
	p.log.Warn().Msg("WebSocket proxying not fully implemented, falling back to HTTP")
	
	// Remove WebSocket-specific headers and treat as regular HTTP
	req.Header.Del("Connection")
	req.Header.Del("Upgrade")
	req.Header.Del("Sec-WebSocket-Key")
	req.Header.Del("Sec-WebSocket-Version")
	
	return p.ProxyHTTP(w, req, false)
}

// GetLocalURL returns the configured local URL
func (p *HTTPProxy) GetLocalURL() string {
	return p.localURL.String()
}