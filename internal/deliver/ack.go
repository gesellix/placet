package deliver

import (
	"fmt"

	"github.com/gesellix/release-it/internal/delivery"
)

func checkAck(data []byte, want delivery.Binding) error {
	ack, err := delivery.ParseAck(data)
	if err != nil {
		return err
	}
	if ack.Binding != want {
		return fmt.Errorf("the acknowledgement is for %+v, not %+v", ack.Binding, want)
	}
	return nil
}
