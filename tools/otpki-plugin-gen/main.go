package main

import (
	"context"
	"fmt"
	"os"

	"github.com/otpki/otpki/tools/otpki-plugin-gen/cmd"
)

func main() {
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "otpki-plugin-gen:", err)
		os.Exit(1)
	}
}
