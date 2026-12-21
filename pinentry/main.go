package main

import (
	"fmt"
	"os"
)

// Version is set at build time via -ldflags "-X main.Version=x.y.z".
var Version = "dev"

func main() {
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--version", "-v":
			fmt.Printf("pinentry-void (Void Pinentry) %s\n", Version)
			return
		case "--cleanup-uninstall":
			if err := RunUninstallCleanup(GetVoidConfigDir(), ""); err != nil {
				fmt.Fprintf(os.Stderr, "cleanup failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	client := NewVoidClient(GetVoidConfigDir())
	if err := RunAssuanLoop(os.Stdin, os.Stdout, client, Version); err != nil {
		fmt.Fprintf(os.Stderr, "pinentry-void error: %v\n", err)
		os.Exit(1)
	}
}
