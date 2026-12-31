package container

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"

	"github.com/otpki/otpki-pkg/log"
	"github.com/otpki/otpki/pkg/api/router"
	"github.com/otpki/otpki/pkg/config"
	"github.com/samber/oops"
)

//go:embed all:ui/*
var frontendFS embed.FS

const (
	spaEntrypoint = "200.html"
	spaPrefix     = "/ui"
	spaDirectory  = "ui"
)

// uiConfigResponse is the runtime manifest served to the SPA at
// /ui/config.json. The client uses it to selectively enable features based on
// which services this instance runs, to resolve the auth gate without a
// bootstrap RPC, and to configure the Connect transport.
type uiConfigResponse struct {
	Services uiServiceFlags `json:"services"`
	Auth     uiAuthFlags    `json:"auth"`
	Connect  uiConnectFlags `json:"connect"`
}

type uiServiceFlags struct {
	Issuance   bool `json:"issuance"`
	Enrollment bool `json:"enrollment"`
	Validation bool `json:"validation"`
}

type uiAuthFlags struct {
	Enabled bool `json:"enabled"`
}

type uiConnectFlags struct {
	Format     config.UIRPCFormat `json:"format"`
	UseHTTPGet bool               `json:"useHttpGet"`
}

// UIServed reports whether the web UI should be served for this instance.
// A VS only instance gets no UI, any instance running the
// issuance or enrollment service serves it.
func UIServed(conf config.Config) bool {
	return conf.App.IssuanceService || conf.App.EnrollmentService
}

func RegisterUI(r *http.ServeMux, log log.Logger, conf config.Config) error {
	uiDir, err := fs.Sub(frontendFS, spaDirectory)
	if err != nil {
		return oops.Wrapf(err, "loading embedded frontend files")
	}
	registerUIConfig(r, conf)
	router.RegisterSPA(r, log, uiDir, spaPrefix, spaEntrypoint, true)
	return nil
}

// registerUIConfig serves the runtime UI manifest
func registerUIConfig(r *http.ServeMux, conf config.Config) {
	payload := uiConfigResponse{
		Services: uiServiceFlags{
			Issuance:   conf.App.IssuanceService,
			Enrollment: conf.App.EnrollmentService,
			Validation: conf.App.ValidationService,
		},
		Auth: uiAuthFlags{
			Enabled: conf.Auth.Enabled,
		},
		Connect: uiConnectFlags{
			Format:     conf.UI.RPCFormat,
			UseHTTPGet: conf.UI.UseHTTPGet,
		},
	}
	r.HandleFunc("GET "+spaPrefix+"/config.json", func(w http.ResponseWriter, req *http.Request) {
		_ = req // Only Enterprise reads installation context from the request.
		response := payload
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(response)
	})
}
