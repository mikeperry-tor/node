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

package quality

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/mysteriumnetwork/node/identity"
	"github.com/mysteriumnetwork/node/trace"
	"github.com/stretchr/testify/assert"
)

type mockEventsTransport struct {
	sentEvent    Event
	sendCalls    int
	mockResponse error
}

func buildMockEventsTransport(mockResponse error) *mockEventsTransport {
	return &mockEventsTransport{mockResponse: mockResponse}
}

func (transport *mockEventsTransport) SendEvent(event Event) error {
	transport.sentEvent = event
	transport.sendCalls++
	return transport.mockResponse
}

func TestSender_SendStartupEvent_SendsToTransport(t *testing.T) {
	mockTransport := buildMockEventsTransport(nil)
	sender := &Sender{Transport: mockTransport, AppVersion: "test version"}

	sender.sendUnlockEvent(identity.AppEventIdentityUnlock{ID: identity.FromAddress("0x1234567890abcdef")})

	sentEvent := mockTransport.sentEvent
	assert.Equal(t, "unlock", sentEvent.EventName)
	assert.Equal(t, appInfo{Name: "myst", Version: "test version", OS: runtime.GOOS, Arch: runtime.GOARCH}, sentEvent.Application)
	assert.NotZero(t, sentEvent.CreatedAt)
}

func TestSender_SendNATMappingSuccessEvent_SendsToTransport(t *testing.T) {
	mockTransport := buildMockEventsTransport(nil)
	sender := &Sender{Transport: mockTransport, AppVersion: "test version"}

	sender.SendNATMappingSuccessEvent("id", "port_mapping", nil)

	sentEvent := mockTransport.sentEvent
	assert.Equal(t, "nat_mapping", sentEvent.EventName)
	assert.Equal(t, appInfo{Name: "myst", Version: "test version", OS: runtime.GOOS, Arch: runtime.GOARCH}, sentEvent.Application)
	assert.NotZero(t, sentEvent.CreatedAt)
	assert.Equal(t, natMappingContext{ID: "id", Successful: true, Stage: "port_mapping"}, sentEvent.Context)
}

func TestSender_SendNATMappingFailEvent_SendsToTransport(t *testing.T) {
	mockTransport := buildMockEventsTransport(nil)

	mockGateways := []map[string]string{
		{"test": "test"},
	}
	mockError := errors.New("mock nat mapping error")

	sender := &Sender{Transport: mockTransport, AppVersion: "test version"}
	sender.SendNATMappingFailEvent("id", "hole_punching", mockGateways, mockError)

	sentEvent := mockTransport.sentEvent
	assert.Equal(t, "nat_mapping", sentEvent.EventName)
	assert.Equal(t, appInfo{Name: "myst", Version: "test version", OS: runtime.GOOS, Arch: runtime.GOARCH}, sentEvent.Application)
	assert.NotZero(t, sentEvent.CreatedAt)
	c := sentEvent.Context.(natMappingContext)
	assert.False(t, c.Successful)
	assert.Equal(t, "mock nat mapping error", *c.ErrorMessage)
	assert.Equal(t, "hole_punching", c.Stage)
	assert.Equal(t, "id", c.ID)
	assert.Equal(t, mockGateways, c.Gateways)
}

func TestSender_SendTraceEvent_SkipsWhenSessionIDEmpty(t *testing.T) {
	mockTransport := buildMockEventsTransport(nil)
	sender := NewSender(mockTransport, "test version")

	sender.sendTraceEvent(trace.Event{ID: "", Key: "Consumer whole Connect", Duration: 10 * time.Millisecond})

	assert.Equal(t, 0, mockTransport.sendCalls)
}

func TestSender_SendTraceEvent_SkipsWhenSessionContextUnknown(t *testing.T) {
	mockTransport := buildMockEventsTransport(nil)
	sender := NewSender(mockTransport, "test version")

	sender.sendTraceEvent(trace.Event{ID: "session-unknown", Key: "Consumer P2P dial", Duration: time.Second})

	assert.Equal(t, 0, mockTransport.sendCalls)
}

func TestSender_SendTraceEvent_SendsWhenSessionContextKnown(t *testing.T) {
	mockTransport := buildMockEventsTransport(nil)
	sender := NewSender(mockTransport, "test version")

	sender.rememberSessionContext(sessionContext{ID: "session-1"})
	sender.sendTraceEvent(trace.Event{ID: "session-1", Key: "Consumer P2P dial", Duration: time.Second})

	assert.Equal(t, 1, mockTransport.sendCalls)
	assert.Equal(t, traceEventName, mockTransport.sentEvent.EventName)

	context, ok := mockTransport.sentEvent.Context.(sessionTraceContext)
	assert.True(t, ok)
	assert.Equal(t, "session-1", context.ID)
	assert.Equal(t, "Consumer P2P dial", context.Stage)
	assert.Equal(t, time.Second, context.Duration)
}
