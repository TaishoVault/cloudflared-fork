# Quick Tunnel - Golang Implementation

A standalone implementation of Cloudflare's quick tunnel functionality, written in Go. This implementation replicates the core features of `cloudflared tunnel --url` without using the original Cloudflare binary or importing their packages.

## Features

- ✅ **Quick Tunnel Creation**: Creates temporary tunnels using Cloudflare's API
- ✅ **Edge Discovery**: Automatic discovery of optimal Cloudflare edge servers
- ✅ **QUIC Protocol**: High-performance QUIC connections to Cloudflare edge
- ✅ **HTTP Proxy**: Forwards HTTP traffic from public URLs to local services
- ✅ **WebSocket Support**: Full WebSocket proxying capabilities
- ✅ **TCP Proxying**: Support for TCP connections
- ✅ **Graceful Shutdown**: Clean shutdown with signal handling

## Usage

```bash
# Build the application
go build -o quick-tunnel ./cmd/quick-tunnel

# Create a tunnel for localhost:8080 (default)
./quick-tunnel

# Create a tunnel for a custom local service
./quick-tunnel --url http://localhost:3000

# Enable verbose logging
./quick-tunnel --verbose
```

## Architecture

The implementation consists of several key components:

### API Client (`pkg/api`)
- Handles communication with Cloudflare's quick tunnel API
- Manages tunnel creation and credential retrieval
- Implements proper authentication and user agent handling

### Edge Discovery (`pkg/edgediscovery`)
- Discovers optimal Cloudflare edge servers using SRV records
- Implements DNS-over-TLS (DoT) fallback for reliable resolution
- Manages regional server selection and load balancing

### Connection Management (`pkg/connection`)
- Establishes QUIC connections to Cloudflare edge servers
- Handles TLS configuration and connection pooling
- Implements tunnel registration and control stream management

### HTTP Proxy (`pkg/ingress`)
- Forwards HTTP requests from public URLs to local services
- Supports WebSocket upgrades and TCP proxying
- Handles request/response transformation and error handling

### Tunnel RPC (`pkg/tunnelrpc`)
- Implements Cloudflare's tunnel protocol using Cap'n Proto
- Handles tunnel registration and configuration updates
- Manages bidirectional communication with edge servers

## Implementation Details

This implementation:

1. **Replicates Core Functionality**: Provides the same user experience as `cloudflared tunnel --url`
2. **Uses Original Constants**: Utilizes the same API endpoints, user agents, and configuration as the original
3. **Independent Codebase**: Does not import or depend on the original cloudflared packages
4. **Production Ready**: Handles real traffic with proper error handling and logging

## Dependencies

- `github.com/quic-go/quic-go` - QUIC protocol implementation
- `github.com/rs/zerolog` - Structured logging
- `github.com/google/uuid` - UUID generation
- `github.com/urfave/cli/v2` - Command-line interface
- `zombiezen.com/go/capnproto2` - Cap'n Proto serialization
- `github.com/prometheus/client_golang` - Metrics collection

## License

This implementation is provided for educational and research purposes. The original cloudflared is licensed under the Apache License 2.0 by Cloudflare, Inc.

## Disclaimer

This is an independent implementation that replicates the functionality of Cloudflare's quick tunnel feature. It is not affiliated with or endorsed by Cloudflare, Inc.