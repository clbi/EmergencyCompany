//go:build windows

package main

import (
	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

// sspiBind loggar in som den inloggade Windows-användaren med Kerberos.
func sspiBind(conn *ldap.Conn, host string) error {
	c, err := gssapi.NewSSPIClient()
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	return conn.GSSAPIBind(c, "ldap/"+host, "")
}
