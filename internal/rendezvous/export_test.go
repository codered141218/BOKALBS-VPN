package rendezvous

import "time"

// SetReconnectWait shortens the pause before a dropped subscription reconnects.
func SetReconnectWait(d time.Duration) func() {
	old := reconnectWait
	reconnectWait = d
	return func() { reconnectWait = old }
}
