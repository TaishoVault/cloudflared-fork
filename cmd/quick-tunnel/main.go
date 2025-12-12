package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/urfave/cli/v2"

	"quick-tunnel/pkg/api"
	"quick-tunnel/pkg/connection"
	"quick-tunnel/pkg/edgediscovery"
	"quick-tunnel/pkg/ingress"
)

const (
	version = "1.0.0"
)

func main() {
	// Setup logging
	log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339})
	
	app := &cli.App{
		Name:    "quick-tunnel",
		Usage:   "Create quick tunnels using Cloudflare's infrastructure",
		Version: version,
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "url",
				Aliases: []string{"u"},
				Value:   "http://localhost:8080",
				Usage:   "Local service URL to tunnel",
			},
			&cli.BoolFlag{
				Name:    "verbose",
				Usage:   "Enable verbose logging",
			},
		},
		Action: runQuickTunnel,
	}

	if err := app.Run(os.Args); err != nil {
		log.Fatal().Err(err).Msg("Application failed")
	}
}

func runQuickTunnel(c *cli.Context) error {
	// Setup logging level
	if c.Bool("verbose") {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	} else {
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}

	localURL := c.String("url")
	log.Info().Str("url", localURL).Msg("Starting quick tunnel")

	// Create HTTP proxy for local service
	proxy, err := ingress.NewHTTPProxy(localURL, &log.Logger)
	if err != nil {
		return fmt.Errorf("failed to create proxy: %v", err)
	}

	log.Info().Str("target", proxy.GetLocalURL()).Msg("Proxy configured for local service")

	// Create quick tunnel client
	userAgent := fmt.Sprintf("quick-tunnel/%s", version)
	client := api.NewQuickTunnelClient(userAgent, &log.Logger)

	// Request a quick tunnel
	tunnelProps, err := client.RequestQuickTunnel()
	if err != nil {
		return fmt.Errorf("failed to request quick tunnel: %v", err)
	}

	log.Info().
		Str("tunnel_id", tunnelProps.Credentials.TunnelID.String()).
		Str("url", tunnelProps.QuickTunnelUrl).
		Msg("Quick tunnel created successfully")

	// Discover edge servers
	log.Info().Msg("Discovering Cloudflare edge servers...")
	regions, err := edgediscovery.ResolveEdge(&log.Logger, "", edgediscovery.Auto)
	if err != nil {
		return fmt.Errorf("failed to discover edge servers: %v", err)
	}

	log.Info().
		Int("available_addrs", regions.AvailableAddrs()).
		Msg("Edge discovery completed")

	// Get an edge address to connect to
	edgeAddr := regions.GetAnyAddress()
	if edgeAddr == nil {
		return fmt.Errorf("no edge addresses available")
	}

	log.Info().
		Str("edge_addr", edgeAddr.UDP.String()).
		Msg("Connecting to edge server")

	// Create tunnel connection
	tunnel := &QuickTunnel{
		credentials: tunnelProps.Credentials,
		edgeAddr:    edgeAddr,
		proxy:       proxy,
		tunnelURL:   tunnelProps.QuickTunnelUrl,
		log:         &log.Logger,
	}

	// Setup graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		log.Info().Msg("Received shutdown signal, closing tunnel...")
		cancel()
	}()

	// Start the tunnel
	log.Info().Msg("Starting tunnel connection...")
	if err := tunnel.Serve(ctx); err != nil && err != context.Canceled {
		return fmt.Errorf("tunnel failed: %v", err)
	}

	log.Info().Msg("Tunnel closed")
	return nil
}

// QuickTunnel represents a quick tunnel connection
type QuickTunnel struct {
	credentials connection.Credentials
	edgeAddr    *edgediscovery.EdgeAddr
	proxy       *ingress.HTTPProxy
	tunnelURL   string
	log         *zerolog.Logger
}

// Serve starts the tunnel connection and serves traffic
func (t *QuickTunnel) Serve(ctx context.Context) error {
	// Get QUIC configuration
	quicConfig := connection.GetQUICConfig()
	tlsConfig := connection.GetTLSConfig()

	// Connect to edge using QUIC
	conn, err := connection.DialQuic(
		ctx,
		quicConfig,
		tlsConfig,
		t.edgeAddr.ToAddrPort(),
		nil, // local IP (nil for auto)
		0,   // connection index
		t.log,
	)
	if err != nil {
		return fmt.Errorf("failed to dial QUIC connection: %v", err)
	}
	defer conn.CloseWithError(0, "tunnel closing")

	t.log.Info().Msg("QUIC connection established")

	// Create control stream handler for tunnel registration
	controlHandler := connection.NewControlStreamRPC(
		t.credentials.TunnelID,
		t.credentials.AccountTag,
		t.credentials.TunnelSecret,
		t.log,
	)

	// Start control stream in a goroutine
	controlCtx, controlCancel := context.WithCancel(ctx)
	defer controlCancel()

	controlErrCh := make(chan error, 1)
	go func() {
		controlErrCh <- controlHandler.ServeControlStream(controlCtx, conn)
	}()

	// Start accepting streams for proxying
	streamErrCh := make(chan error, 1)
	go func() {
		streamErrCh <- controlHandler.AcceptStreams(controlCtx, conn, t.proxy)
	}()

	t.log.Info().Msg("Tunnel is now active and ready to serve traffic")
	t.log.Info().Str("url", "https://"+t.tunnelURL).
		Msg("Your tunnel is available at this URL")

	// Wait for either context cancellation or an error
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-controlErrCh:
		if err != nil && err != context.Canceled {
			return fmt.Errorf("control stream error: %v", err)
		}
		return err
	case err := <-streamErrCh:
		if err != nil && err != context.Canceled {
			return fmt.Errorf("stream handling error: %v", err)
		}
		return err
	}
}