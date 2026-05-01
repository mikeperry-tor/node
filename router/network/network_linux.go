//go:build linux && !android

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

package network

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/jackpal/gateway"
)

// RoutingTable implements a set of platform specific tool for creating, deleting
// and observe routing tables rules for a different needs.
type RoutingTable struct{}

// DiscoverGateway returns system default gateway.
// It first tries "ip route get 1.1.1.1" which correctly handles policy routing
// tables (e.g. Docker Desktop's Linux VM puts the default route in table 1 rather
// than the main table, so /proc/net/route — used by jackpal/gateway — has no
// default entry).
//
// Why this implementation uses an "ip" subprocess:
//
//  1. It matches kernel policy-routing semantics (same behavior as RTM_GETROUTE)
//     and works in Docker Desktop Linux VMs where only non-main tables have the
//     default route.
//  2. iproute2 is available in our Linux runtime images.
//  3. It keeps this code dependency-light.
//
// Two no-subprocess alternatives are viable if we later prefer in-process
// netlink over command invocation:
//
//   - github.com/vishvananda/netlink RouteGet(), which wraps RTM_GETROUTE.
//   - A direct rtnetlink implementation (e.g. via mdlayher/netlink or
//     jsimonetti/rtnetlink) issuing RTM_GETROUTE and parsing RTA_GATEWAY.
//
// Falls back to jackpal/gateway on command or parse failure.
func (t *RoutingTable) DiscoverGateway() (net.IP, error) {
	if gw := discoverGatewayViaRouteGet(); gw != nil {
		return gw, nil
	}
	return gateway.DiscoverGateway()
}

// discoverGatewayViaRouteGet runs "ip route get 1.1.1.1" and parses the
// "via X.X.X.X" token from the output.  Returns nil if the command fails or
// the output cannot be parsed.
//
// Notes:
// - "ip route get" follows RPDB/ip rule policy routing, not just table main.
// - This helper is Linux-only and does not affect non-Linux platform builds.
func discoverGatewayViaRouteGet() net.IP {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "ip", "route", "get", "1.1.1.1").CombinedOutput()
	if err != nil {
		return nil
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if f == "via" && i+1 < len(fields) {
			if ip := net.ParseIP(fields[i+1]); ip != nil {
				return ip
			}
		}
	}
	return nil
}

// ExcludeRule adds a single IP address to be excluded from the main tunnelled traffic.
// Traffic sent to the IP address will be directed to the system default gaitway
// instead of tunnel.
func (t *RoutingTable) ExcludeRule(ip, gw net.IP) error {
	_, err := exec.Command("sudo", "ip", "route", "add", ip.String(), "via", gw.String()).CombinedOutput()
	if err != nil {
		return err
	}
	return nil
}

// DeleteRule removes excluded routing table rule to return it back to routing
// thought the tunnel.
func (t *RoutingTable) DeleteRule(ip, gw net.IP) error {
	_, err := exec.Command("sudo", "ip", "route", "delete", ip.String(), "via", gw.String()).CombinedOutput()
	if err != nil {
		return err
	}
	return nil
}
