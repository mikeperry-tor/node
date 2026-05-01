package p2p

// ChannelEndpoints returns the best-effort local/remote endpoint pair for a channel.
// It prefers the channel transport endpoints and falls back to service endpoints
// when the channel remote endpoint is unknown.
func ChannelEndpoints(channel Channel) (string, string) {
	localAddr, remoteAddr := ConnEndpoints(channel.Conn())
	if remoteAddr == "unknown" {
		fallbackLocal, fallbackRemote := ConnEndpoints(channel.ServiceConn())
		if localAddr == "unknown" {
			localAddr = fallbackLocal
		}
		remoteAddr = fallbackRemote
	}

	return localAddr, remoteAddr
}

// ConnEndpoints returns local and remote endpoint strings for a connection.
func ConnEndpoints(conn ServiceConn) (string, string) {
	if conn == nil {
		return "unknown", "unknown"
	}

	localAddr := "unknown"
	if addr := conn.LocalAddr(); addr != nil {
		localAddr = addr.String()
	}

	remoteAddr := "unknown"
	if addr := conn.RemoteAddr(); addr != nil {
		remoteAddr = addr.String()
	}

	return localAddr, remoteAddr
}
