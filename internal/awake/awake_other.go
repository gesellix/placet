//go:build !darwin && !windows && !linux

package awake

func start(string) (func(), error) { return nil, ErrUnsupported }
