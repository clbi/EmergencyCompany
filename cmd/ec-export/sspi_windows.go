//go:build windows

package main

import (
	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

// sspiBind signs in as the signed-in Windows user with Kerberos.
func sspiBind(conn *ldap.Conn, host string) error {
	c, err := gssapi.NewSSPIClient()
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return conn.GSSAPIBind(c, "ldap/"+host, "")
}
