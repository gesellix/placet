package deliver

import (
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/gesellix/placet/internal/delivery"
)

// checkAck checks an acknowledgement against the binding and, for a signed
// payload (nonce not empty), against the nonce only the runner could read.
func checkAck(data []byte, want delivery.Binding, nonce string) error {
	ack, err := delivery.ParseAck(data)
	if err != nil {
		return err
	}
	if ack.Binding != want {
		return fmt.Errorf("the acknowledgement is for %+v, not %+v", ack.Binding, want)
	}
	if nonce != "" && subtle.ConstantTimeCompare([]byte(ack.Nonce), []byte(nonce)) != 1 {
		return errors.New("the acknowledgement does not carry this delivery's nonce: the runner did not write it")
	}
	return nil
}
