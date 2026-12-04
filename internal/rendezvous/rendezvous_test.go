package rendezvous_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codered141218/bokalbs-vpn/internal/rendezvous"
	"github.com/codered141218/bokalbs-vpn/internal/rendezvous/rvtest"
)

func TestPublishPollSubscribe(t *testing.T) {
	srv := httptest.NewServer(rvtest.NewNtfy())
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	host := rendezvous.New(srv.URL, []byte("psk-of-the-network-0123456789abc"))
	player := rendezvous.New(srv.URL, []byte("psk-of-the-network-0123456789abc"))
	stranger := rendezvous.New(srv.URL, []byte("a-different-password-key-xxxxxxx"))
	if host.Topic() != player.Topic() || host.Topic() == stranger.Topic() {
		t.Fatal("topic must depend on the password only")
	}

	got := make(chan rendezvous.Message, 4)
	go host.Subscribe(ctx, func(m rendezvous.Message) { got <- m })
	time.Sleep(100 * time.Millisecond)

	if err := host.Publish(ctx, rendezvous.Message{Role: rendezvous.RoleHost, Endpoints: []string{"203.0.113.7:47820"}}); err != nil {
		t.Fatal(err)
	}
	m, err := player.Latest(ctx, rendezvous.RoleHost, time.Hour)
	if err != nil || m.Endpoints[0] != "203.0.113.7:47820" {
		t.Fatalf("latest: %v %+v", err, m)
	}
	if _, err := player.Latest(ctx, rendezvous.RoleKnock, time.Hour); err != rendezvous.ErrNotFound {
		t.Fatalf("expected not found, got %v", err)
	}

	// Forged message on the right topic (someone without the password) is ignored.
	httpPost(t, srv.URL+"/"+host.Topic(), "garbage-not-encrypted")

	_ = player.Publish(ctx, rendezvous.Message{Role: rendezvous.RoleKnock, Endpoints: []string{"198.51.100.9:5000"}})
	for {
		select {
		case m := <-got:
			if m.Role == rendezvous.RoleKnock {
				if m.Endpoints[0] != "198.51.100.9:5000" {
					t.Fatalf("knock %+v", m)
				}
				return
			}
		case <-time.After(3 * time.Second):
			t.Fatal("subscriber did not receive the knock")
		}
	}
}

func httpPost(t *testing.T, url, body string) {
	t.Helper()
	resp, err := http.Post(url, "text/plain", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

// A knock posted while the host's subscription is down (Wi-Fi change, PC
// waking from sleep) must still reach the host once it reconnects.
func TestSubscribeReplaysMessagesMissedWhileDisconnected(t *testing.T) {
	defer rendezvous.SetReconnectWait(300 * time.Millisecond)()
	ntfy := rvtest.NewNtfy()
	srv := httptest.NewServer(ntfy)
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk := []byte("psk-of-the-network-0123456789abc")
	host := rendezvous.New(srv.URL, psk)
	player := rendezvous.New(srv.URL, psk)

	got := make(chan rendezvous.Message, 8)
	go host.Subscribe(ctx, func(m rendezvous.Message) { got <- m })
	time.Sleep(100 * time.Millisecond)

	for round, ep := range []string{"198.51.100.1:1", "198.51.100.2:2"} {
		// Round 0: nothing seen yet, so the reconnect resumes from the time
		// the stream opened. Round 1: it resumes from the last message.
		ntfy.DropStreams()
		time.Sleep(50 * time.Millisecond)
		if err := player.Publish(ctx, rendezvous.Message{Role: rendezvous.RoleKnock, Endpoints: []string{ep}}); err != nil {
			t.Fatal(err)
		}
		select {
		case m := <-got:
			if m.Endpoints[0] != ep {
				t.Fatalf("round %d: got %+v", round, m)
			}
			if m.Received == 0 {
				t.Fatalf("round %d: service time not recorded", round)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("round %d: knock sent while disconnected was lost", round)
		}
	}
	select {
	case m := <-got:
		t.Fatalf("message delivered twice: %+v", m)
	case <-time.After(500 * time.Millisecond):
	}
}

// A player's PC clock being wrong must not make the host ignore the knock.
func TestAgeUsesServiceClock(t *testing.T) {
	m := rendezvous.Message{Time: time.Now().Add(-time.Hour).Unix(), Received: time.Now().Unix()}
	if m.Age() > time.Minute {
		t.Fatalf("age %v should come from the service clock", m.Age())
	}
	m.Received = 0
	if m.Age() < 59*time.Minute {
		t.Fatalf("age %v should fall back to the sender's clock", m.Age())
	}
}
