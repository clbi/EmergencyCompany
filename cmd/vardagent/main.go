// Command vardagent kör tjänstecontainrar och VM:ar på uppdrag av dirigenten.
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
	fmt.Fprintln(os.Stderr, "vardagent: inte implementerad än")
	os.Exit(1)
}
