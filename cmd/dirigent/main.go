// Command dirigent kör webb-GUI:t och planmotorn som bygger upp företagets miljö.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/clbi/emergencycompany/internal/version"
)

func main() {
	showVersion := flag.Bool("version", false, "skriv ut version och avsluta")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	fmt.Fprintln(os.Stderr, "dirigent: inte implementerad än")
	os.Exit(1)
}
