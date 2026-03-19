package command

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// Build metadata injected at compile time via -ldflags.
var (
	// BuildVersion is the semver string of the client binary.
	BuildVersion = "N/A"
	// BuildDate is the ISO-8601 build date.
	BuildDate = "N/A"
)

// global flags shared across all commands.
var (
	flagServer   string
	flagCertFile string
	flagPassword string
)

// Root is the top-level Cobra command for the GophKeeper CLI.
var Root = &cobra.Command{
	Use:   "gophkeeper",
	Short: "GophKeeper — secure password manager CLI",
	Long: `GophKeeper is a client-server password manager.

All secret data is encrypted locally using AES-256-GCM before being sent to
the server. The server never sees your plaintext secrets.`,
}

func init() {
	Root.PersistentFlags().StringVarP(&flagServer, "server", "s", "localhost:3200",
		"GophKeeper server address (host:port)")
	Root.PersistentFlags().StringVar(&flagCertFile, "cert", "",
		"Path to server TLS certificate (PEM). Leave empty for insecure mode.")
	Root.PersistentFlags().StringVarP(&flagPassword, "password", "p", "",
		"Master password used to encrypt/decrypt secrets")

	Root.AddCommand(
		versionCmd,
		registerCmd,
		loginCmd,
		logoutCmd,
		addCmd,
		listCmd,
		getCmd,
		deleteCmd,
		syncCmd,
	)
}

// versionCmd prints build version and date.
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the client version and build date",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Fprintf(os.Stdout, "GophKeeper client\n  version: %s\n  built:   %s\n",
			BuildVersion, BuildDate)
	},
}
