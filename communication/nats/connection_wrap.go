/*
 * Copyright (C) 2019 The "MysteriumNetwork/node" Authors.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package nats

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	nats_lib "github.com/nats-io/nats.go"
	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/mysteriumnetwork/node/requests"
)

const (
	// DefaultBrokerScheme broker scheme.
	DefaultBrokerScheme = "nats"
	// DefaultBrokerPort broker port.
	DefaultBrokerPort = 4222
)

// ParseServerURL validates given NATS server address.
func ParseServerURL(serverURI string) (*url.URL, error) {
	// Add scheme first otherwise serverURL.Parse() fails.
	if !strings.HasPrefix(serverURI, DefaultBrokerScheme) {
		serverURI = fmt.Sprintf("%s://%s", DefaultBrokerScheme, serverURI)
	}

	serverURL, err := url.Parse(serverURI)
	if err != nil {
		return nil, errors.Wrapf(err, `failed to parse NATS server URI "%s"`, serverURI)
	}

	if serverURL.Port() == "" {
		serverURL.Host = fmt.Sprintf("%s:%d", serverURL.Host, DefaultBrokerPort)
	}

	return serverURL, nil
}

// ParseServerURIs validates given list of NATS server addresses.
func ParseServerURIs(serverURIs []string) ([]*url.URL, error) {
	serverURLs := make([]*url.URL, len(serverURIs))

	for i, server := range serverURIs {
		natsURL, err := ParseServerURL(server)
		if err != nil {
			return nil, err
		}

		serverURLs[i] = natsURL
	}

	return serverURLs, nil
}

func newConnection(dialer requests.DialContext, purpose string, serverURIs ...string) (*ConnectionWrap, error) {
	if purpose == "" {
		purpose = "unspecified"
	}

	return &ConnectionWrap{
		servers: serverURIs,
		onClose: func() {},
		dialer:  dialer,
		purpose: purpose,
	}, nil
}

// ConnectionWrap defines wrapped connection to NATS server(s).
type ConnectionWrap struct {
	*nats_lib.Conn

	dialer requests.DialContext

	servers []string
	onClose func()
	purpose string

	lastConnectedMu   sync.RWMutex
	lastConnectedURL  string
	lastConnectedAddr string
}

func (c *ConnectionWrap) rememberConnectedEndpoint(conn *nats_lib.Conn) {
	if conn == nil {
		return
	}

	url := conn.ConnectedUrlRedacted()
	addr := conn.ConnectedAddr()
	if url == "" && addr == "" {
		return
	}

	c.lastConnectedMu.Lock()
	if url != "" {
		c.lastConnectedURL = url
	}
	if addr != "" {
		c.lastConnectedAddr = addr
	}
	c.lastConnectedMu.Unlock()
}

func (c *ConnectionWrap) lastConnectedEndpoint() (string, string) {
	c.lastConnectedMu.RLock()
	defer c.lastConnectedMu.RUnlock()

	return c.lastConnectedURL, c.lastConnectedAddr
}

func (c *ConnectionWrap) connectOptions() nats_lib.Options {
	options := nats_lib.GetDefaultOptions()
	options.Servers = c.servers
	options.MaxReconnect = -1
	options.ReconnectWait = 1 * time.Second
	options.PingInterval = 10 * time.Second
	options.Timeout = 10 * time.Second
	options.RetryOnFailedConnect = true

	connFields := func(e *zerolog.Event, conn *nats_lib.Conn) *zerolog.Event {
		e = e.Str("connection_purpose", c.purpose).Int("server_count", len(c.servers))

		cachedURL, cachedAddr := c.lastConnectedEndpoint()
		e = e.Str("last_connected_url", cachedURL).Str("last_connected_addr", cachedAddr)

		if conn == nil {
			return e
		}

		c.rememberConnectedEndpoint(conn)

		e = e.
			Str("connected_url", conn.ConnectedUrlRedacted()).
			Str("connected_addr", conn.ConnectedAddr()).
			Bool("is_reconnecting", conn.IsReconnecting())

		if lastErr := conn.LastError(); lastErr != nil {
			e = e.Str("last_error", lastErr.Error())
		}

		return e
	}

	options.ClosedCB = func(conn *nats_lib.Conn) {
		e := connFields(log.Debug(), conn)
		if conn != nil && conn.LastError() != nil {
			e = connFields(log.Warn(), conn)
		}
		e.Msg("NATS: connection closed")
	}
	options.DisconnectedErrCB = func(conn *nats_lib.Conn, err error) {
		e := connFields(log.Debug(), conn)
		if err != nil {
			e = connFields(log.Warn(), conn).Err(err)
		}
		e.Msg("NATS: disconnected")
	}
	options.ReconnectedCB = func(conn *nats_lib.Conn) {
		c.rememberConnectedEndpoint(conn)
		connFields(log.Info(), conn).Msg("NATS: reconnected")
	}

	if c.dialer != nil {
		options.CustomDialer = &dialer{c.dialer}
		// Skip the NATS library's own host lookup so that all DNS resolution
		// goes through the SwarmDialer / BrokerConnector pipeline instead.
		//
		// Why this is needed:
		//
		// BrokerConnector.resolveServers() pre-expands broker hostnames to IPs
		// before the initial Connect(), so the initial connection is usually fine
		// either way. The danger is on *reconnects*: NATS rotates through its
		// server list, which still contains the original hostname-form URL. When
		// that URL is picked, createConn() (nats.go v1.31) calls
		// net.LookupHost(hostname) with *no timeout* while holding nc.mu. Any
		// concurrent goroutine calling RequestWithContext cannot acquire nc.mu
		// and therefore cannot observe ctx.Done(), causing the goroutine to hang
		// for 60-120s until the OS DNS timeout fires. In Docker host-networking
		// and Docker Desktop environments, where the stub resolver can stall
		// during container startup, this is reliably triggered.
		//
		// Why this is safe:
		//
		// When SkipHostLookup is true, createConn() falls back to passing the
		// raw address to the CustomDialer unchanged. The SwarmDialer's own
		// DialContext then receives the address, resolves it via ResolveContext
		// (with a 10s timeout and no shared lock held), and races multiple
		// resolved IPs in parallel. Resolution still happens — it just moves
		// entirely into the context-aware, timeout-bounded code path that this
		// codebase already owns. P2P, STUN, WireGuard, and NAT traversal code
		// use entirely separate networking stacks and are unaffected.
		options.SkipHostLookup = true
	}

	return options
}

// Open starts the connection: left for test compatibility.
// Deprecated: Use nats.BrokerConnector#Connect() instead.
func (c *ConnectionWrap) Open() (err error) {
	c.Conn, err = c.connectOptions().Connect()
	if err != nil {
		log.Warn().Err(err).Msgf("Failed to connect to NATS servers %v, will reconnect again", c.connectOptions().Servers)
	} else {
		c.rememberConnectedEndpoint(c.Conn)
	}

	return nil
}

// Close destructs the connection.
func (c *ConnectionWrap) Close() {
	if c.Conn != nil {
		c.Conn.Close()
	}
	c.onClose()
}

// Servers returns list of currently connected servers.
func (c *ConnectionWrap) Servers() []string {
	return c.servers
}

type dialer struct {
	dialer requests.DialContext
}

func (d *dialer) Dial(network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nats_lib.DefaultTimeout)
	defer cancel()

	return d.dialer(ctx, network, address)
}
