package main

import (
	"context"

	"github.com/otpki/otpki/internal/container"
	"github.com/samber/do/v2"
)

func main() {
	exported, err := container.ExportMigrationsIfConfigured()
	if err != nil {
		panic(err)
	}
	if exported {
		return
	}

	c := container.New()
	defer func() { _ = c.Shutdown() }()

	server := c.GetApp()
	if err := server.Start(do.MustInvoke[context.Context](c.Injector)); err != nil {
		panic(err)
	}
}
