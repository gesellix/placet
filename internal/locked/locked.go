// Package locked holds values that deliver keeps for a while, such as the
// passphrase of a local vault or the decrypted identity, on a best-effort
// basis out of reach: in a memguard enclave, encrypted with a key that
// memguard keeps in locked memory (not swapped, left out of core dumps
// where the system allows it). The plain value exists only while Open runs,
// in a locked buffer that is wiped right after.
//
// memguard panics when it cannot lock memory (a low RLIMIT_MEMLOCK, for
// example). Then the value is kept in plain memory instead, and Limited
// says why, for a warning. Go may still have copied a value before it got
// here; this narrows the window, it cannot close it.
package locked

import (
	"errors"
	"fmt"
	"sync"

	"github.com/awnumar/memguard"
)

// Value is a value kept out of reach between uses.
type Value struct {
	mu      sync.Mutex
	enclave *memguard.Enclave
	plain   []byte // only when memory could not be locked
	limited error  // why plain is used
	gone    bool
}

// newEnclave is memguard.NewEnclave; tests replace it to fail like memguard.
var newEnclave = memguard.NewEnclave

// ErrForgotten is returned by Open after Destroy.
var ErrForgotten = errors.New("the value was forgotten")

// New takes over b: it moves the value into an enclave and wipes b.
func New(b []byte) *Value {
	v := &Value{}
	if len(b) == 0 {
		return v
	}
	e, err := seal(b)
	if err == nil {
		v.enclave = e
		return v
	}
	v.limited = err
	v.plain = make([]byte, len(b))
	copy(v.plain, b)
	clear(b)
	return v
}

// seal turns memguard's panic into an error.
func seal(b []byte) (e *memguard.Enclave, err error) {
	defer func() {
		if r := recover(); r != nil {
			e, err = nil, fmt.Errorf("memory could not be locked: %v", r)
		}
	}()
	return newEnclave(b), nil
}

// Open calls fn with the plain value, which is valid only while fn runs:
// fn must not keep it or a part of it.
func (v *Value) Open(fn func(plain []byte) error) (err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.gone {
		return ErrForgotten
	}
	if v.enclave == nil {
		return fn(v.plain)
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("open a kept value: %v", r)
		}
	}()
	buf, err := v.enclave.Open()
	if err != nil {
		return fmt.Errorf("open a kept value: %w", err)
	}
	defer buf.Destroy()
	return fn(buf.Bytes())
}

// Destroy forgets the value. It may be called more than once, also on nil.
func (v *Value) Destroy() {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.plain)
	v.plain, v.enclave, v.gone = nil, nil, true
}

// Limited returns why the value is in plain memory, nil when it is locked.
func (v *Value) Limited() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.limited
}
