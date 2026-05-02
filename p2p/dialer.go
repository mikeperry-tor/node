/*
 * Copyright (C) 2020 The "MysteriumNetwork/node" Authors.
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

package p2p

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sync"
	"time"

	nats_lib "github.com/nats-io/nats.go"
	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/proto"

	"github.com/mysteriumnetwork/node/communication/nats"
	node_config "github.com/mysteriumnetwork/node/config"
	"github.com/mysteriumnetwork/node/core/ip"
	"github.com/mysteriumnetwork/node/core/port"
	"github.com/mysteriumnetwork/node/eventbus"
	"github.com/mysteriumnetwork/node/firewall"
	"github.com/mysteriumnetwork/node/identity"
	"github.com/mysteriumnetwork/node/nat/traversal"
	"github.com/mysteriumnetwork/node/p2p/compat"
	"github.com/mysteriumnetwork/node/pb"
	"github.com/mysteriumnetwork/node/router"
	"github.com/mysteriumnetwork/node/services/quic/connection/server"
	"github.com/mysteriumnetwork/node/trace"
)

const maxBrokerConnectAttempts = 25

type brokerConnectorWithPurpose interface {
	ConnectWithPurpose(purpose string, serverURLs ...*url.URL) (nats.Connection, error)
}

// Dialer knows how to exchange p2p keys and encrypted configuration and creates ready to use p2p channels.
type Dialer interface {
	// Dial exchanges p2p configuration via broker, performs NAT pinging if needed
	// and create p2p channel which is ready for communication.
	Dial(ctx context.Context, consumerID, providerID identity.Identity, serviceType string, contactDef ContactDefinition, tracer *trace.Tracer) (Channel, error)
}

// NewDialer creates new p2p communication dialer which is used on consumer side.
func NewDialer(broker brokerConnector, signer identity.SignerFactory, verifierFactory identity.VerifierFactory, ipResolver ip.Resolver, portPool port.ServicePortSupplier, eventBus eventbus.EventBus) Dialer {
	return &dialer{
		broker:          broker,
		ipResolver:      ipResolver,
		signer:          signer,
		verifierFactory: verifierFactory,
		portPool:        portPool,
		consumerPinger:  traversal.NewPinger(traversal.DefaultPingConfig(), eventbus.New()),
		eventBus:        eventBus,
	}
}

// dialer implements Dialer interface.
type dialer struct {
	portPool        port.ServicePortSupplier
	broker          brokerConnector
	consumerPinger  natConsumerPinger
	signer          identity.SignerFactory
	verifierFactory identity.VerifierFactory
	ipResolver      ip.Resolver
	eventBus        eventbus.EventBus
}

// Dial exchanges p2p configuration via broker, performs NAT pinging if needed
// and create p2p channel which is ready for communication.
func (m *dialer) Dial(ctx context.Context, consumerID, providerID identity.Identity, serviceType string, contactDef ContactDefinition, tracer *trace.Tracer) (Channel, error) {
	dialStartedAt := time.Now()
	config := &p2pConnectConfig{tracer: tracer}

	// Send initial exchange with signed consumer public key.
	brokerConn, err := m.connect(contactDef, tracer)
	if err != nil {
		log.Warn().Err(err).Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial failed during broker connect")
		return nil, fmt.Errorf("could not open broker conn: %w", err)
	}
	log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial finished broker connect")
	defer brokerConn.Close()

	peerReady := make(chan struct{})
	readySubject := channelHandlersReadySubject(providerID, serviceType)
	handlersReadyMsgCount := 0
	var firstHandlersReadyMsgElapsed time.Duration
	lastHandlersReadyValue := ""
	var handlersReadyMu sync.Mutex
	var once sync.Once
	log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Str("provider_id", providerID.Address).Str("service_type", serviceType).Str("subject", readySubject).Msg("Consumer P2P dial subscribing to handlers-ready subject")
	_, err = brokerConn.Subscribe(readySubject, func(msg *nats_lib.Msg) {
		handlersReadyMu.Lock()
		handlersReadyMsgCount++
		if handlersReadyMsgCount == 1 {
			firstHandlersReadyMsgElapsed = time.Since(dialStartedAt)
		}
		msgCount := handlersReadyMsgCount
		firstMsgElapsed := firstHandlersReadyMsgElapsed
		handlersReadyMu.Unlock()

		log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Str("provider_id", providerID.Address).Str("service_type", serviceType).Str("subject", msg.Subject).Str("reply_subject", msg.Reply).Int("data_len", len(msg.Data)).Msg("Consumer P2P dial received handlers-ready broker message")
		handlersReadyValue, err := m.channelHandlersReady(msg)
		if err != nil {
			log.Err(err).Dur("elapsed", time.Since(dialStartedAt)).Dur("first_handlers_ready_msg_elapsed", firstMsgElapsed).Int("handlers_ready_msg_count", msgCount).Str("provider_id", providerID.Address).Str("service_type", serviceType).Str("subject", msg.Subject).Int("data_len", len(msg.Data)).Msg("Consumer P2P dial failed to process handlers-ready message")
			return
		}
		once.Do(func() { close(peerReady) })
		handlersReadyMu.Lock()
		lastHandlersReadyValue = handlersReadyValue
		handlersReadyMu.Unlock()
		log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Dur("first_handlers_ready_msg_elapsed", firstMsgElapsed).Int("handlers_ready_msg_count", msgCount).Str("handlers_ready_value", handlersReadyValue).Str("provider_id", providerID.Address).Str("service_type", serviceType).Msg("Consumer P2P dial processed handlers-ready message")
	})
	if err != nil {
		log.Warn().Err(err).Dur("elapsed", time.Since(dialStartedAt)).Str("provider_id", providerID.Address).Str("service_type", serviceType).Str("subject", readySubject).Msg("Consumer P2P dial failed subscribing to handlers-ready subject")
		return nil, fmt.Errorf("could not subscribe to ready subject: %w", err)
	}

	config, err = m.startConfigExchange(config, ctx, brokerConn, providerID, serviceType, consumerID)
	if err != nil {
		log.Warn().Err(err).Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial failed during config exchange")
		return nil, fmt.Errorf("could not exchange config: %w", err)
	}
	log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial finished config exchange")

	if config.compatibility < 2 {
		return nil, fmt.Errorf("peer using compatibility version lower than 2: %d", config.compatibility)
	}

	if serviceType != "openvpn" && serviceType != "quic_scraping" { // OpenVPN does this automatically, we don't need to perform it manually, QUIC don't need this.
		excludeStartedAt := time.Now()
		if err := router.ExcludeIP(net.ParseIP(config.peerIP())); err != nil {
			log.Warn().Err(err).Dur("elapsed", time.Since(excludeStartedAt)).Msg("Consumer P2P dial failed excluding peer IP from routes")
			return nil, fmt.Errorf("failed to exclude peer IP from default routes: %w", err)
		}
		log.Debug().Dur("elapsed", time.Since(excludeStartedAt)).Str("peer_ip", config.peerIP()).Msg("Consumer P2P dial finished excluding peer IP from routes")
	}

	var quicServer *server.QuicServer
	if serviceType == "quic_scraping" {
		quicServer, err = server.NewQuicServer()
		if err != nil {
			return nil, fmt.Errorf("could not create QUIC server: %w", err)
		}

		go quicServer.Start(ctx)

		port, err := quicServer.WaitForListenPort(ctx)
		if err != nil {
			quicServer.Close()
			return nil, fmt.Errorf("could not wait for listen addr: %w", err)
		}

		config.peerURL = net.JoinHostPort(node_config.GetString(node_config.FlagQUICDomain), port)
		log.Info().Msgf("Consumer expecting provider at %s", config.peerURL)
	} else {
		allowStartedAt := time.Now()
		if _, err := firewall.AllowIPAccess(config.peerPublicIP); err != nil {
			log.Warn().Err(err).Dur("elapsed", time.Since(allowStartedAt)).Msg("Consumer P2P dial failed allowing peer IP access")
			return nil, fmt.Errorf("could not add peer IP firewall rule: %w", err)
		}
		log.Debug().Dur("elapsed", time.Since(allowStartedAt)).Str("peer_public_ip", config.peerPublicIP).Msg("Consumer P2P dial finished allowing peer IP access")

		prepareStartedAt := time.Now()
		config.publicIP, config.localPorts, err = m.prepareLocalPorts(config)
		if err != nil {
			log.Warn().Err(err).Dur("elapsed", time.Since(prepareStartedAt)).Msg("Consumer P2P dial failed preparing local ports")
			return nil, fmt.Errorf("could not prepare ports: %w", err)
		}
		log.Debug().Dur("elapsed", time.Since(prepareStartedAt)).Int("local_ports", len(config.localPorts)).Msg("Consumer P2P dial finished preparing local ports")

		stunStartedAt := time.Now()
		config.publicPorts = stunPorts(consumerID, m.eventBus, config.localPorts...)
		log.Debug().Dur("elapsed", time.Since(stunStartedAt)).Int("public_ports", len(config.publicPorts)).Msg("Consumer P2P dial finished STUN port discovery")
	}

	// Finally send consumer encrypted and signed connect config in ack message.
	err = m.ackConfigExchange(config, ctx, brokerConn, providerID, serviceType, consumerID)
	if err != nil {
		if quicServer != nil {
			quicServer.Close()
		}
		log.Warn().Err(err).Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial failed during config ack")
		return nil, fmt.Errorf("could not ack config: %w", err)
	}
	log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial finished config ack")

	dial := m.dialPinger
	if len(config.peerURL) > 0 {
		dial = m.dialQUIC(quicServer)
	} else if len(config.peerPorts) == requiredConnCount {
		dial = m.dialDirect
	}
	conn1, conn2, err := dial(ctx, providerID, config)
	if err != nil {
		if quicServer != nil {
			quicServer.Close()
		}
		log.Warn().Err(err).Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial failed during transport dial")
		return nil, fmt.Errorf("could not dial p2p channel: %w", err)
	}
	log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial finished transport dial")

	// Wait until provider confirms that channel handlers are ready.
	traceAck := config.tracer.StartStage("Consumer P2P dial ack")
	handlersReadyWaitStartedAt := time.Now()
	log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Str("provider_id", providerID.Address).Str("service_type", serviceType).Msg("Consumer P2P dial waiting for handlers-ready notification")
	select {
	case <-peerReady:
		handlersReadyMu.Lock()
		msgCount := handlersReadyMsgCount
		firstMsgElapsed := firstHandlersReadyMsgElapsed
		lastValue := lastHandlersReadyValue
		handlersReadyMu.Unlock()
		log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Dur("wait_elapsed", time.Since(handlersReadyWaitStartedAt)).Dur("first_handlers_ready_msg_elapsed", firstMsgElapsed).Int("handlers_ready_msg_count", msgCount).Str("handlers_ready_value", lastValue).Str("provider_id", providerID.Address).Str("service_type", serviceType).Msg("Consumer P2P dial unblocked by handlers-ready signal")
	case <-ctx.Done():
		handlersReadyMu.Lock()
		msgCount := handlersReadyMsgCount
		firstMsgElapsed := firstHandlersReadyMsgElapsed
		lastValue := lastHandlersReadyValue
		handlersReadyMu.Unlock()
		log.Warn().Err(ctx.Err()).Dur("elapsed", time.Since(dialStartedAt)).Dur("wait_elapsed", time.Since(handlersReadyWaitStartedAt)).Dur("first_handlers_ready_msg_elapsed", firstMsgElapsed).Int("handlers_ready_msg_count", msgCount).Str("last_handlers_ready_value", lastValue).Str("provider_id", providerID.Address).Str("service_type", serviceType).Str("peer_public_ip", config.peerPublicIP).Int("peer_ports", len(config.peerPorts)).Bool("has_peer_url", len(config.peerURL) > 0).Int("compatibility", config.compatibility).Msg("Consumer P2P dial timed out waiting for handlers ready")
		if quicServer != nil {
			quicServer.Close()
		}
		return nil, fmt.Errorf("timeout while performing configuration exchange: %w", ctx.Err())
	}

	var channel communicationChannel
	if serviceType == "quic_scraping" {
		channel = newChannelQuic(conn1, providerID, config.compatibility)
		channel.setUpnpPortsRelease(func() {
			if err := quicServer.Close(); err != nil {
				log.Error().Err(err).Msg("Failed to close QUIC server")
			}
		})
	} else {
		channel, err = newChannel(conn1, config.privateKey, config.peerPubKey, config.compatibility)
		if err != nil {
			return nil, fmt.Errorf("could not create p2p channel during dial: %w", err)
		}
	}

	channel.setTracer(tracer)
	channel.setServiceConn(conn2)
	channel.setPeerID(providerID)

	if err := channel.launchReadSendLoops(); err != nil {
		channel.Close()
		log.Warn().Err(err).Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial failed launching channel loops")
		return nil, fmt.Errorf("could not launch read send loops: %w", err)
	}

	config.tracer.EndStage(traceAck)
	log.Debug().Dur("elapsed", time.Since(dialStartedAt)).Msg("Consumer P2P dial finished")

	return channel, nil
}

type communicationChannel interface {
	Channel
	setTracer(tracer *trace.Tracer)
	setServiceConn(conn ServiceConn)
	setPeerID(id identity.Identity)
	setUpnpPortsRelease(release func())
	launchReadSendLoops() error
}

func (m *dialer) connect(contactDef ContactDefinition, tracer *trace.Tracer) (conn nats.Connection, err error) {
	trace := tracer.StartStage("Consumer P2P connect")
	defer tracer.EndStage(trace)
	startedAt := time.Now()

	// broker connect might fail due to reconfiguration of network routes in progress
	for i := 0; i < maxBrokerConnectAttempts; i++ {
		serverURLs, err := nats.ParseServerURIs(contactDef.BrokerAddresses)
		if err != nil {
			return nil, err
		}

		if purposeAwareConnector, ok := m.broker.(brokerConnectorWithPurpose); ok {
			conn, err = purposeAwareConnector.ConnectWithPurpose("dial-temporary", serverURLs...)
		} else {
			conn, err = m.broker.Connect(serverURLs...)
		}
		if err != nil {
			log.Warn().Msgf("broker connect failed - attempting again in 1sec: %s", err)
			time.Sleep(time.Second)
			continue
		}
		log.Debug().Int("attempt", i+1).Dur("elapsed", time.Since(startedAt)).Msg("Consumer P2P broker connect succeeded")
		break
	}
	return conn, err
}

func (m *dialer) startConfigExchange(config *p2pConnectConfig, ctx context.Context, brokerConn nats.Connection, providerID identity.Identity, serviceType string, consumerID identity.Identity) (*p2pConnectConfig, error) {
	trace := config.tracer.StartStage("Consumer P2P exchange")
	defer config.tracer.EndStage(trace)
	startedAt := time.Now()

	pubKey, privateKey, err := GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("could not generate consumer p2p keys: %w", err)
	}

	beginExchangeMsg := &pb.P2PConfigExchangeMsg{
		PublicKey: pubKey.Hex(),
	}
	log.Debug().Msgf("Consumer %s sending public key %s to provider %s", consumerID.Address, beginExchangeMsg.PublicKey, providerID.Address)
	packedMsg, err := packSignedMsg(m.signer, consumerID, beginExchangeMsg)
	if err != nil {
		return nil, fmt.Errorf("could not pack signed message: %v", err)
	}
	requestStartedAt := time.Now()
	requestSubject := configExchangeSubject(providerID, serviceType)
	log.Debug().Str("subject", requestSubject).Str("provider_id", providerID.Address).Str("service_type", serviceType).Msg("Consumer P2P config exchange request started")
	exchangeMsgBrokerReply, err := m.sendSignedMsg(ctx, requestSubject, packedMsg, brokerConn)
	if err != nil {
		log.Warn().Err(err).Dur("elapsed", time.Since(requestStartedAt)).Msg("Consumer P2P config exchange request failed")
		return nil, fmt.Errorf("could not send signed message: %w", err)
	}
	log.Debug().Dur("elapsed", time.Since(requestStartedAt)).Int("reply_bytes", len(exchangeMsgBrokerReply)).Str("subject", requestSubject).Msg("Consumer P2P config exchange request finished")

	// Parse provider response with public key and encrypted and signed connection config.
	exchangeMsgReplySignedMsg, _, err := unpackSignedMsg(m.verifierFactory(providerID), exchangeMsgBrokerReply)
	if err != nil {
		return nil, fmt.Errorf("could not unpack peer signed message: %w", err)
	}
	var exchangeMsgReply pb.P2PConfigExchangeMsg
	if err := proto.Unmarshal(exchangeMsgReplySignedMsg.Data, &exchangeMsgReply); err != nil {
		return nil, fmt.Errorf("could not unmarshal peer signed message payload: %w", err)
	}
	peerPubKey, err := DecodePublicKey(exchangeMsgReply.PublicKey)
	if err != nil {
		return nil, err
	}
	peerConnConfig, err := decryptConnConfigMsg(exchangeMsgReply.ConfigCiphertext, privateKey, peerPubKey)
	if err != nil {
		return nil, fmt.Errorf("could not decrypt peer conn config: %w", err)
	}

	config.publicKey = pubKey
	config.compatibility = int(peerConnConfig.Compatibility)
	config.privateKey = privateKey
	config.peerPubKey = peerPubKey
	config.peerPublicIP = peerConnConfig.PublicIP
	config.peerPorts = int32ToIntSlice(peerConnConfig.Ports)
	config.peerURL = peerConnConfig.Url
	log.Debug().Dur("elapsed", time.Since(startedAt)).Str("peer_public_ip", config.peerPublicIP).Int("peer_ports", len(config.peerPorts)).Bool("has_peer_url", len(config.peerURL) > 0).Int("compatibility", config.compatibility).Msg("Consumer P2P config exchange finished")
	return config, nil
}

func (m *dialer) ackConfigExchange(config *p2pConnectConfig, ctx context.Context, brokerConn nats.Connection, providerID identity.Identity, serviceType string, consumerID identity.Identity) error {
	trace := config.tracer.StartStage("Consumer P2P exchange ack")
	defer config.tracer.EndStage(trace)
	startedAt := time.Now()

	connConfig := &pb.P2PConnectConfig{
		PublicIP:      config.publicIP,
		Ports:         intToInt32Slice(config.publicPorts),
		Url:           config.peerURL,
		Compatibility: compat.Compatibility,
	}
	connConfigCiphertext, err := encryptConnConfigMsg(connConfig, config.privateKey, config.peerPubKey)
	if err != nil {
		return fmt.Errorf("could not encrypt config msg: %v", err)
	}
	endExchangeMsg := &pb.P2PConfigExchangeMsg{
		PublicKey:        config.publicKey.Hex(),
		ConfigCiphertext: connConfigCiphertext,
	}
	log.Debug().Msgf("Consumer %s sending ack with encrypted config to provider %s", consumerID.Address, providerID.Address)
	packedMsg, err := packSignedMsg(m.signer, consumerID, endExchangeMsg)
	if err != nil {
		return fmt.Errorf("could not pack signed message: %v", err)
	}

	// simple broker Publish will not work here since we have to delay Consumer from pinging Provider
	//  until provider receives consumer config ( IP, ports ) and starts pinging Consumer first.
	// This is why we use broker Request method to be sure that Provider processed our given configuration.
	// To improve speed here investigate options to reduce broker communication round trip.
	requestStartedAt := time.Now()
	ackSubject := configExchangeACKSubject(providerID, serviceType)
	log.Debug().Str("subject", ackSubject).Str("provider_id", providerID.Address).Str("public_ip", config.publicIP).Int("public_ports", len(config.publicPorts)).Bool("has_peer_url", len(config.peerURL) > 0).Int("compatibility", compat.Compatibility).Msg("Consumer P2P config ack request started")
	_, err = m.sendSignedMsg(ctx, ackSubject, packedMsg, brokerConn)
	if err != nil {
		log.Warn().Err(err).Dur("elapsed", time.Since(requestStartedAt)).Msg("Consumer P2P config ack request failed")
		return fmt.Errorf("could not send signed msg: %v", err)
	}
	log.Debug().Dur("elapsed", time.Since(requestStartedAt)).Str("subject", ackSubject).Msg("Consumer P2P config ack request finished")
	log.Debug().Dur("elapsed", time.Since(startedAt)).Msg("Consumer P2P exchange ack finished")

	return nil
}

func (m *dialer) prepareLocalPorts(config *p2pConnectConfig) (string, []int, error) {
	trace := config.tracer.StartStage("Consumer P2P exchange (ports)")
	defer config.tracer.EndStage(trace)
	startedAt := time.Now()

	// Finally send consumer encrypted and signed connect config in ack message.
	publicIPStartedAt := time.Now()
	publicIP, err := m.ipResolver.GetPublicIP()
	if err != nil {
		log.Warn().Err(err).Dur("elapsed", time.Since(publicIPStartedAt)).Msg("Consumer P2P public IP lookup failed")
		return "", nil, fmt.Errorf("could not get public IP: %v", err)
	}
	log.Debug().Dur("elapsed", time.Since(publicIPStartedAt)).Str("public_ip", publicIP).Msg("Consumer P2P public IP lookup finished")

	acquireStartedAt := time.Now()
	localPorts, err := acquireLocalPorts(m.portPool, len(config.peerPorts))
	if err != nil {
		log.Warn().Err(err).Dur("elapsed", time.Since(acquireStartedAt)).Msg("Consumer P2P local port allocation failed")
		return publicIP, nil, fmt.Errorf("could not acquire local ports: %v", err)
	}
	log.Debug().Dur("elapsed", time.Since(acquireStartedAt)).Int("local_ports", len(localPorts)).Msg("Consumer P2P local port allocation finished")
	log.Debug().Dur("elapsed", time.Since(startedAt)).Msg("Consumer P2P exchange (ports) finished")

	return publicIP, localPorts, nil
}

func (m *dialer) dialDirect(ctx context.Context, providerID identity.Identity, config *p2pConnectConfig) (ServiceConn, ServiceConn, error) {
	trace := config.tracer.StartStage("Consumer P2P dial (upnp)")
	defer config.tracer.EndStage(trace)

	log.Debug().Msg("Skipping provider ping")

	ip := defaultInterfaceAddress()
	conn1, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: config.localPorts[0]}, &net.UDPAddr{IP: net.ParseIP(config.peerIP()), Port: config.peerPorts[0]})
	if err != nil {
		return nil, nil, fmt.Errorf("could not create UDP conn for p2p channel: %w", err)
	}
	conn2, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: config.localPorts[1]}, &net.UDPAddr{IP: net.ParseIP(config.peerIP()), Port: config.peerPorts[1]})
	if err != nil {
		return nil, nil, fmt.Errorf("could not create UDP conn for service: %w", err)
	}

	if err := router.ProtectUDPConn(conn1); err != nil {
		return nil, nil, fmt.Errorf("failed to protect udp connection: %w", err)
	}

	if err := router.ProtectUDPConn(conn2); err != nil {
		return nil, nil, fmt.Errorf("failed to protect udp connection: %w", err)
	}

	return conn1, conn2, err
}

func (m *dialer) dialQUIC(quicServer *server.QuicServer) func(ctx context.Context, providerID identity.Identity, config *p2pConnectConfig) (ServiceConn, ServiceConn, error) {
	return func(ctx context.Context, providerID identity.Identity, config *p2pConnectConfig) (ServiceConn, ServiceConn, error) {
		conn1, err := quicServer.CommunicationConn(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("could not get QUIC communication connection: %w", err)
		}
		conn2, err := quicServer.TransportConn(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("could not get QUIC transport connection: %w", err)
		}

		return conn1, conn2, nil
	}
}

func (m *dialer) dialPinger(ctx context.Context, providerID identity.Identity, config *p2pConnectConfig) (ServiceConn, ServiceConn, error) {
	trace := config.tracer.StartStage("Consumer P2P dial (pinger)")
	defer config.tracer.EndStage(trace)
	startedAt := time.Now()

	if _, err := firewall.AllowIPAccess(config.peerPublicIP); err != nil {
		return nil, nil, fmt.Errorf("could not add peer IP firewall rule: %w", err)
	}

	ip := defaultInterfaceAddress()
	log.Debug().Msgf("Pinging provider %s  using ports %v:%v", providerID.Address, config.localPorts, config.peerPorts)
	conns, err := m.consumerPinger.PingProviderPeer(ctx, ip, config.peerIP(), config.localPorts, config.peerPorts, consumerInitialTTL, requiredConnCount)
	if err != nil {
		log.Warn().Err(err).Dur("elapsed", time.Since(startedAt)).Msg("Consumer P2P pinger dial failed")
		return nil, nil, fmt.Errorf("could not ping peer: %w", err)
	}
	log.Debug().Dur("elapsed", time.Since(startedAt)).Int("connections", len(conns)).Msg("Consumer P2P pinger dial finished")
	return conns[0], conns[1], nil
}

func (m *dialer) sendSignedMsg(ctx context.Context, subject string, msg []byte, brokerConn nats.Connection) ([]byte, error) {
	reply, err := brokerConn.RequestWithContext(ctx, subject, msg)
	if err != nil {
		return nil, fmt.Errorf("could not send broker request to subject %s: %v", subject, err)
	}
	return reply.Data, nil
}

func (m *dialer) channelHandlersReady(msg *nats_lib.Msg) (string, error) {
	log.Debug().Str("subject", msg.Subject).Int("data_len", len(msg.Data)).Msg("Consumer P2P handlers-ready decode started")
	var handlersReady pb.P2PChannelHandlersReady
	if err := proto.Unmarshal(msg.Data, &handlersReady); err != nil {
		log.Warn().Err(err).Str("subject", msg.Subject).Int("data_len", len(msg.Data)).Msg("Consumer P2P handlers-ready decode failed")
		return "", fmt.Errorf("failed to unmarshal handlers ready message: %w", err)
	}
	log.Debug().Str("subject", msg.Subject).Str("value", handlersReady.Value).Msg("Consumer P2P handlers-ready decoded")
	if handlersReady.Value != "HANDLERS READY" {
		log.Warn().Str("subject", msg.Subject).Str("value", handlersReady.Value).Msg("Consumer P2P handlers-ready had unexpected value")
		return handlersReady.Value, errors.New("incorrect handlers ready message value")
	}
	log.Debug().Str("subject", msg.Subject).Msg("Consumer P2P handlers-ready value validated")

	return handlersReady.Value, nil
}
