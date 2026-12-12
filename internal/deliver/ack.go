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
	if ack.Binding != want {
		return fmt.Errorf("the acknowledgement is for %+v, not %+v", ack.Binding, want)
	}
	return nil
}
