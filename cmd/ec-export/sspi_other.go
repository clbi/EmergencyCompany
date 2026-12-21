//go:build !windows

package main

import (
	"errors"

	"github.com/go-ldap/ldap/v3"
)

func sspiBind(*ldap.Conn, string) error {
	return errors.New("only on Windows")
}
