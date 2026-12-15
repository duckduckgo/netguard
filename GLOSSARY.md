# Netguard

The packet engine behind DuckDuckGo's App Tracking Protection and Network Protection on Android. It relays apps' traffic between the VPN's tun device and real sockets and decides what to block.

## Language

### TCP relay

**Forward queue**:
Data an app sent on a TCP connection that netguard hasn't passed to the server yet, ordered by sequence number.
_Avoid_: forward list, send buffer

**Acknowledged sequence**:
The next sequence number netguard expects from the app on a TCP connection, and the one it acknowledges. It moves when data leaves the forward queue and when the app's SYN or FIN is consumed. Data moves it only once the whole segment holding that data has been passed to the server.
_Avoid_: remote seq (in prose), forwarded sequence
