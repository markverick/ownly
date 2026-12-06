package tlv

import (
	"encoding/hex"
	"testing"

	enc "github.com/named-data/ndnd/std/encoding"
	"github.com/named-data/ndnd/std/types/optional"
)

func TestRefreshPongSession(t *testing.T) {
	pong := &RefreshPong{RequestId: "r", Requester: "u", Responder: "o", Freshness: 1, SentAt: "t", SessionID: optional.Some("abcd:2")}
	parsed, err := ParseRefreshPong(enc.NewWireView(pong.Encode()), false)
	if err != nil || parsed.SessionID != pong.SessionID {
		t.Fatalf("session round trip: pong=%+v err=%v", parsed, err)
	}
	// Response encoded before the optional session field was added.
	legacy, err := hex.DecodeString("fd05a00172fd05a20175fd05a4016ffd05a60101fd05a80174")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = ParseRefreshPong(enc.NewBufferView(legacy), false)
	if err != nil || parsed.SessionID.IsSet() || parsed.Responder != "o" {
		t.Fatalf("legacy response: pong=%+v err=%v", parsed, err)
	}
}
