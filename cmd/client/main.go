package main

import (
	"fmt"
	"os"

	"github.com/Bekw/gophkeeper/internal/client/command"
)

var (
	buildVersion = "N/A"
	buildDate    = "N/A"
)

func main() {
	command.BuildVersion = buildVersion
	command.BuildDate = buildDate

	if err := command.Root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
