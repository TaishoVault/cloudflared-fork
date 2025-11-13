package connection

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/quic-go/quic-go"
	"github.com/rs/zerolog"

	"quick-tunnel/pkg/tunnelrpc"
	"quick-tunnel/pkg/tunnelrpc/pogs"
	rpcquic "quick-tunnel/pkg/tunnelrpc/quic"
)

const (
	// HTTPHeaderKey is used to get or set http headers in QUIC ALPN if the underlying proxy connection type is HTTP.
	HTTPHeaderKey = "HttpHeader"
	// HTTPMethodKey is used to get or set http method in QUIC ALPN if the underlying proxy connection type is HTTP.
	HTTPMethodKey = "HttpMethod"
	// HTTPHostKey is used to get or set http host in QUIC ALPN if the underlying proxy connection type is HTTP.
	HTTPHostKey = "HttpHost"
)

// HTTPProxy interface to avoid import cycles
type HTTPProxy interface {
	ProxyHTTP(w ResponseWriter, req *http.Request, isWebsocket bool) error
	ProxyTCP(ctx context.Context, rwa ReadWriteAcker, req *TCPRequest) error
	GetLocalURL() string
}

// ControlStreamRPC handles the control stream for tunnel registration using Cap'n Proto RPC
type ControlStreamRPC struct {
	tunnelID     uuid.UUID
	accountTag   string
	tunnelSecret []byte
	logger       *zerolog.Logger
	client       tunnelrpc.RegistrationClient
}

// NewControlStreamRPC creates a new control stream handler using Cap'n Proto RPC
func NewControlStreamRPC(tunnelID uuid.UUID, accountTag string, tunnelSecret []byte, logger *zerolog.Logger) *ControlStreamRPC {
	return &ControlStreamRPC{
		tunnelID:     tunnelID,
		accountTag:   accountTag,
		tunnelSecret: tunnelSecret,
		logger:       logger,
	}
}

// ServeControlStream handles the control stream for tunnel registration using Cap'n Proto RPC
func (c *ControlStreamRPC) ServeControlStream(ctx context.Context, conn quic.Connection) error {
	// Open the control stream (first stream)
	controlStream, err := conn.OpenStream()
	if err != nil {
		return fmt.Errorf("failed to open control stream: %w", err)
	}
	defer controlStream.Close()

	c.logger.Debug().Msg("Control stream opened, setting up RPC connection")

	// Set up Cap'n Proto RPC over the stream
	c.client = tunnelrpc.NewRegistrationClient(ctx, controlStream, 30*time.Second)

	c.logger.Debug().Msg("RPC connection established, attempting registration")

	// Register the tunnel connection
	if err := c.registerConnection(ctx); err != nil {
		return fmt.Errorf("failed to register connection: %w", err)
	}

	c.logger.Info().Msg("Tunnel registered successfully")

	// Keep the control stream alive
	<-ctx.Done()
	
	// Clean up
	if c.client != nil {
		c.client.Close()
	}
	
	return ctx.Err()
}

// registerConnection registers the tunnel connection using Cap'n Proto RPC
func (c *ControlStreamRPC) registerConnection(ctx context.Context) error {
	// Create tunnel auth
	auth := pogs.TunnelAuth{
		AccountTag:   c.accountTag,
		TunnelSecret: c.tunnelSecret,
	}

	// Create connection options
	clientID := uuid.New()
	connOptions := &pogs.ConnectionOptions{
		Client: pogs.ClientInfo{
			ClientID: clientID[:], // Convert UUID to []byte
			Features: []string{"quick-tunnel"},
			Version:  "2024.11.0", // Use a reasonable version
			Arch:     "amd64",
		},
		OriginLocalIP:   net.ParseIP("127.0.0.1"),
		ReplaceExisting: false,
	}

	c.logger.Debug().
		Str("tunnel_id", c.tunnelID.String()).
		Msg("Sending RegisterConnection RPC call")

	// Register the connection
	connDetails, err := c.client.RegisterConnection(
		ctx,
		auth,
		c.tunnelID,
		connOptions,
		0, // connection index
		net.ParseIP("127.0.0.1"), // edge address
	)
	if err != nil {
		return fmt.Errorf("RegisterConnection RPC failed: %w", err)
	}

	c.logger.Info().
		Str("tunnel_id", c.tunnelID.String()).
		Interface("connection_details", connDetails).
		Msg("Successfully registered tunnel connection")

	return nil
}

// UpdateConfiguration implements pogs.ConfigurationManager interface
func (c *ControlStreamRPC) UpdateConfiguration(ctx context.Context, version int32, config []byte) *pogs.UpdateConfigurationResponse {
	// For quick tunnel, we don't need dynamic configuration updates
	return &pogs.UpdateConfigurationResponse{
		LastAppliedVersion: version,
	}
}

// AcceptStreams handles incoming streams for proxying using Cloudflare's protocol
func (c *ControlStreamRPC) AcceptStreams(ctx context.Context, conn quic.Connection, proxy HTTPProxy) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			// Accept incoming streams
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				c.logger.Error().Err(err).Msg("Failed to accept stream")
				continue
			}

			// Handle stream in goroutine using Cloudflare's RPC protocol
			go c.handleDataStream(ctx, stream, proxy)
		}
	}
}

// handleDataStream handles an individual stream using Cloudflare's protocol
func (c *ControlStreamRPC) handleDataStream(ctx context.Context, quicStream quic.Stream, proxy HTTPProxy) {
	defer quicStream.Close()

	c.logger.Debug().Msg("Handling incoming data stream")

	// Wrap the stream with a no-op closer to prevent early closure
	noCloseStream := &nopCloserReadWriter{ReadWriteCloser: quicStream}
	
	// Create a Cloudflare server to handle the stream
	ss := rpcquic.NewCloudflaredServer(func(ctx context.Context, stream *rpcquic.RequestServerStream) error {
		return c.handleRequest(ctx, stream, proxy)
	}, nil, c, 30*time.Second)
	if err := ss.Serve(ctx, noCloseStream); err != nil {
		c.logger.Debug().Err(err).Msg("Failed to handle QUIC stream")
		quicStream.CancelWrite(0)
	}
}

// handleRequest handles a request using Cloudflare's protocol
func (c *ControlStreamRPC) handleRequest(ctx context.Context, stream *rpcquic.RequestServerStream, proxy HTTPProxy) error {
	request, err := stream.ReadConnectRequestData()
	if err != nil {
		return err
	}

	c.logger.Debug().
		Str("type", request.Type.String()).
		Str("dest", request.Dest).
		Msg("Received connection request")

	if err, connectResponseSent := c.dispatchRequest(ctx, stream, request, proxy); err != nil {
		c.logger.Err(err).Str("type", request.Type.String()).Str("dest", request.Dest).Msg("Request failed")

		// if the connectResponse was already sent and we had an error, we need to propagate it up
		if connectResponseSent {
			return err
		}

		var metadata []pogs.Metadata
		if writeRespErr := stream.WriteConnectResponseData(err, metadata...); writeRespErr != nil {
			return writeRespErr
		}
	}

	return nil
}

// dispatchRequest dispatches the request to the origin depending on the type
func (c *ControlStreamRPC) dispatchRequest(ctx context.Context, stream *rpcquic.RequestServerStream, request *pogs.ConnectRequest, proxy HTTPProxy) (err error, connectResponseSent bool) {
	switch request.Type {
	case pogs.ConnectionTypeHTTP, pogs.ConnectionTypeWebsocket:
		tracedReq, err := c.buildHTTPRequest(ctx, request, stream)
		if err != nil {
			return err, false
		}
		w := c.newHTTPResponseAdapter(stream)
		return proxy.ProxyHTTP(&w, tracedReq, request.Type == pogs.ConnectionTypeWebsocket), w.connectResponseSent

	case pogs.ConnectionTypeTCP:
		rwa := &streamReadWriteAcker{RequestServerStream: stream}
		metadata := request.MetadataMap()
		return proxy.ProxyTCP(ctx, rwa, &TCPRequest{
			Dest:      request.Dest,
			FlowID:    metadata["FlowID"],
			CfTraceID: metadata["cf-trace-id"],
		}), rwa.connectResponseSent
	default:
		return fmt.Errorf("unsupported connection type: %s", request.Type), false
	}
}

// buildHTTPRequest builds an HTTP request from the ConnectRequest metadata
func (c *ControlStreamRPC) buildHTTPRequest(ctx context.Context, connectRequest *pogs.ConnectRequest, body io.ReadCloser) (*http.Request, error) {
	metadata := connectRequest.MetadataMap()
	dest := connectRequest.Dest
	method := metadata[HTTPMethodKey]
	host := metadata[HTTPHostKey]

	req, err := http.NewRequestWithContext(ctx, method, dest, body)
	if err != nil {
		return nil, err
	}

	req.Host = host
	for _, metadata := range connectRequest.Metadata {
		if strings.Contains(metadata.Key, HTTPHeaderKey) {
			// Remove the "HttpHeader:" prefix to get the actual header name
			headerName := strings.TrimPrefix(metadata.Key, HTTPHeaderKey+":")
			req.Header.Add(headerName, metadata.Val)
		}
	}

	return req, nil
}

// newHTTPResponseAdapter creates an HTTP response adapter for the stream
func (c *ControlStreamRPC) newHTTPResponseAdapter(s *rpcquic.RequestServerStream) httpResponseAdapter {
	return httpResponseAdapter{RequestServerStream: s, headers: make(http.Header)}
}

// httpResponseAdapter adapts a RequestServerStream to http.ResponseWriter
type httpResponseAdapter struct {
	*rpcquic.RequestServerStream
	headers             http.Header
	connectResponseSent bool
}

func (hrw *httpResponseAdapter) Header() http.Header {
	return hrw.headers
}

func (hrw *httpResponseAdapter) WriteHeader(status int) {
	if hrw.connectResponseSent {
		return
	}
	hrw.WriteRespHeaders(status, hrw.headers)
}

func (hrw *httpResponseAdapter) WriteRespHeaders(status int, header http.Header) error {
	metadata := make([]pogs.Metadata, 0)
	metadata = append(metadata, pogs.Metadata{Key: "HttpStatus", Val: strconv.Itoa(status)})
	for k, vv := range header {
		for _, v := range vv {
			httpHeaderKey := fmt.Sprintf("%s:%s", HTTPHeaderKey, k)
			metadata = append(metadata, pogs.Metadata{Key: httpHeaderKey, Val: v})
		}
	}

	hrw.connectResponseSent = true
	return hrw.WriteConnectResponseData(nil, metadata...)
}

func (hrw *httpResponseAdapter) Write(p []byte) (int, error) {
	// Make sure to send WriteHeader response if not called yet
	if !hrw.connectResponseSent {
		_ = hrw.WriteRespHeaders(http.StatusOK, hrw.headers)
	}
	return hrw.RequestServerStream.Write(p)
}

func (hrw *httpResponseAdapter) AddTrailer(key, value string) {
	// For simplicity, we'll add trailers as regular headers
	hrw.headers.Add(key, value)
}

func (hrw *httpResponseAdapter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	// For QUIC streams, we can't really hijack the connection
	// Return an error to indicate this is not supported
	return nil, nil, fmt.Errorf("hijacking not supported for QUIC streams")
}

// streamReadWriteAcker is a light wrapper over QUIC streams with a callback to send response back to the client
type streamReadWriteAcker struct {
	*rpcquic.RequestServerStream
	connectResponseSent bool
}

// AckConnection acks response back to the proxy
func (s *streamReadWriteAcker) AckConnection(tracePropagation string) error {
	metadata := []pogs.Metadata{}
	if tracePropagation != "" {
		metadata = append(metadata, pogs.Metadata{Key: "cf-trace-id", Val: tracePropagation})
	}
	s.connectResponseSent = true
	return s.WriteConnectResponseData(nil, metadata...)
}

// nopCloserReadWriter wraps a ReadWriteCloser but ignores Close() calls
type nopCloserReadWriter struct {
	io.ReadWriteCloser
}

func (n *nopCloserReadWriter) Close() error {
	// No-op close to prevent early stream closure
	return nil
}

// streamConn wraps a QUIC stream to implement net.Conn interface
type streamConn struct {
	stream quic.Stream
}

func (s *streamConn) Read(b []byte) (n int, err error) {
	return s.stream.Read(b)
}

func (s *streamConn) Write(b []byte) (n int, err error) {
	return s.stream.Write(b)
}

func (s *streamConn) Close() error {
	return s.stream.Close()
}

func (s *streamConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (s *streamConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (s *streamConn) SetDeadline(t time.Time) error {
	s.stream.SetReadDeadline(t)
	s.stream.SetWriteDeadline(t)
	return nil
}

func (s *streamConn) SetReadDeadline(t time.Time) error {
	return s.stream.SetReadDeadline(t)
}

func (s *streamConn) SetWriteDeadline(t time.Time) error {
	return s.stream.SetWriteDeadline(t)
}

// Header implements http.ResponseWriter
func (s *streamConn) Header() http.Header {
	return make(http.Header)
}

// WriteHeader implements http.ResponseWriter
func (s *streamConn) WriteHeader(statusCode int) {
	// For now, we'll just ignore the status code
	// In a full implementation, this would write HTTP response headers
}

// Flush implements http.Flusher
func (s *streamConn) Flush() {
	// QUIC streams are automatically flushed
}

// CloseWrite implements ReadWriteAcker
func (s *streamConn) CloseWrite() error {
	return s.stream.Close()
}

// WriteRespHeaders implements ResponseWriter
func (s *streamConn) WriteRespHeaders(status int, header http.Header) error {
	// For now, just write a basic HTTP response
	response := fmt.Sprintf("HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for key, values := range header {
		for _, value := range values {
			response += fmt.Sprintf("%s: %s\r\n", key, value)
		}
	}
	response += "\r\n"
	_, err := s.Write([]byte(response))
	return err
}

// AddTrailer implements ResponseWriter
func (s *streamConn) AddTrailer(trailerName, trailerValue string) {
	// For now, we'll ignore trailers
}

// Hijack implements http.Hijacker
func (s *streamConn) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return s, bufio.NewReadWriter(bufio.NewReader(s), bufio.NewWriter(s)), nil
}