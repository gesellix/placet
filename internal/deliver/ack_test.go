package deliver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gesellix/placet/internal/delivery"
)

func TestCheckAck(t *testing.T) {
	want := delivery.Binding{RunID: "100", RunAttempt: "1", CheckRunID: "555"}
	ack := func(b delivery.Binding, format int, nonce string) []byte {
		data, err := json.Marshal(delivery.Ack{Format: format, Binding: b, Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if err := checkAck(ack(want, 2, "n"), want, "n"); err != nil {
		t.Fatal(err)
	}
	if err := checkAck(ack(want, 1, ""), want, ""); err != nil {
		t.Fatalf("older runner: %v", err)
	}
	for name, tc := range map[string]struct {
		data  []byte
		nonce string
		want  string
	}{
		"other attempt":   {ack(delivery.Binding{RunID: "100", RunAttempt: "2", CheckRunID: "555"}, 2, "n"), "n", "the acknowledgement is for"},
		"other check run": {ack(delivery.Binding{RunID: "100", RunAttempt: "1", CheckRunID: "556"}, 2, "n"), "n", "the acknowledgement is for"},
		"other run":       {ack(delivery.Binding{RunID: "101", RunAttempt: "1", CheckRunID: "555"}, 2, "n"), "n", "the acknowledgement is for"},
		"wrong nonce":     {ack(want, 2, "m"), "n", "does not carry this delivery's nonce"},
		"v1 for signed":   {ack(want, 1, ""), "n", "does not carry this delivery's nonce"},
		"garbage":         {[]byte("{"), "n", "parse the acknowledgement"},
	} {
		if err := checkAck(tc.data, want, tc.nonce); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
