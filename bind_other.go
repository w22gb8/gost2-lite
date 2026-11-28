//go:build !linux

package main

import (
	"fmt"
	"net"
)

func bindInterface(_ *net.Dialer, name string) error {
	return fmt.Errorf("interface %q: only supported on Linux", name)
}
