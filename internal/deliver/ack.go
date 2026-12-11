package deliver

import (
	"encoding/json"
	"fmt"

	"github.com/gesellix/release-it/internal/delivery"
)

func checkAck(data []byte, want delivery.Binding) error {
	var ack delivery.Ack
	if err := json.Unmarshal(data, &ack); err != nil {
		return fmt.Errorf("read the acknowledgement: %w", err)
	}
	if ack.Format < 1 || ack.Format > delivery.FormatVersion {
		return fmt.Errorf("acknowledgement format %d", ack.Format)
	}
	got := delivery.Binding{RunID: ack.RunID, RunAttempt: ack.RunAttempt, Job: ack.Job}
	if got != want {
		return fmt.Errorf("the acknowledgement is for %+v, not %+v", got, want)
	}
	return nil
}
