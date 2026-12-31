package config

import (
	"slices"
	"strings"
	"time"

	"github.com/otpki/otpki/pkg/appsecret"
	"github.com/otpki/otpki/pkg/outboundtls"

	"dario.cat/mergo"
	"github.com/otpki/otpki-pkg/log"
	"github.com/samber/oops"
)

// Config is the root application configuration.
type Config struct {
	App         AppConfig             `mapstructure:"app"`
	Log         LogConfig             `mapstructure:"log"`
	Server      ServerConfig          `mapstructure:"server"`
	UI          UIConfig              `mapstructure:"ui"`
	Migrations  MigrationExportConfig `mapstructure:"migrations"`
	Backends    BackendsConfig        `mapstructure:"backends"`
	PubSub      PubSubConfig          `mapstructure:"pubsub"`
	Crypto      CryptoConfig          `mapstructure:"crypto"`
	Auth        AuthConfig            `mapstructure:"auth"`
	OutboundTLS outboundtls.Config    `mapstructure:"outbound_tls"`
	OTEL        OTELConfig            `mapstructure:"otel"`
	Tasks       TasksConfig           `mapstructure:"tasks"`
	StateStores StateStoreConfigs     `mapstructure:"statestore"`
}

func DefaultConfig() Config {
	return Config{
		App: AppConfig{
			IssuanceService:   true,
			EnrollmentService: true,
			ValidationService: true,
			Keyspace: KeyspaceConfig{
				App:      "otpki",
				TenantID: "default",
			},
		},
		Log: LogConfig{
			Level: log.DebugLevel,
		},
		Server: ServerConfig{
			HTTPListener:   ":15580",
			AllowedOrigins: []string{"*"},
			EnableWebUI:    true,
		},
		UI: UIConfig{
			RPCFormat:  UIRPCFormatBytes,
			UseHTTPGet: true,
		},
		Backends: DefaultBackendsConfig(),
		PubSub:   DefaultPubSubConfig(),
		Crypto:   appsecret.DefaultConfig(),
		Auth: AuthConfig{
			Enabled:                 true,
			ClientCertificateHeader: "X-Client-Certificate",
			// TODO: Require explicit OIDC credentials outside development; coordinate
			// local realm provisioning and migration before changing the bundled secret.
			DefaultProvider: AuthDefaultProvider{ // #nosec G101 -- Public local-development OIDC credentials; non-development enforcement remains deferred above.
				Name:                   "internal",
				ClientId:               "otpki-service",
				ClientSecret:           "dev-service-secret-change-me",
				IssuerUrl:              "https://pki.localhost/kc/realms/otpki",
				RedirectUrl:            "/auth/callback",       // relative: resolved against the request origin at runtime
				PostLogoutUrl:          "/auth/login/internal", // relative: resolved against the request origin at runtime
				Scopes:                 []string{"openid"},
				MaxSkew:                5 * time.Minute,
				SessionMaxInactive:     2 * time.Hour,
				SessionMaxLength:       24 * time.Hour,
				CreateUnknownUsers:     true,
				CreateUnknownRoles:     true,
				X509DirectGrantEnabled: true,
				X509CertForwardHeader:  "Client-Cert",
			},
		},
		OTEL: OTELConfig{
			Enabled:          true,
			ServiceName:      "OTPKI-All",
			ServiceVersion:   "v0.0.1",
			CollectorAddress: "localhost:4317",
			CollectorMode:    CollectorModeGRPC,
		},
		Tasks: TasksConfig{
			UserPasswordExpireInterval: 30 * time.Minute,
		},
		StateStores: DefaultStateStoreConfigs(),
	}
}

type CollectorMode string

const (
	CollectorModeGRPC CollectorMode = "grpc"
	CollectorModeHTTP CollectorMode = "http"
)

func (c *CollectorMode) UnmarshalText(text []byte) error {
	value := CollectorMode(text)

	switch value {
	case CollectorModeGRPC, CollectorModeHTTP:
		*c = value
		return nil
	default:
		return oops.Errorf("invalid collector mode %q", string(text))
	}
}

type RedisType string

const (
	RedisTypeNode    RedisType = "node"
	RedisTypeCluster RedisType = "cluster"
)

func (r *RedisType) UnmarshalText(text []byte) error {
	value := RedisType(text)

	switch value {
	case RedisTypeNode, RedisTypeCluster:
		*r = value
		return nil
	default:
		return oops.Errorf("invalid state provider %q", string(text))
	}
}

// AppConfig controls which application services are enabled.
type AppConfig struct {
	IssuanceService   bool           `mapstructure:"issuance_service"`
	EnrollmentService bool           `mapstructure:"enrollment_service"`
	ValidationService bool           `mapstructure:"validation_service"`
	Keyspace          KeyspaceConfig `mapstructure:"keyspace"`
}

// KeyspaceConfig is used to create cache keys
type KeyspaceConfig struct {
	App       string `mapstructure:"app"`
	Env       string `mapstructure:"env"`
	TestRunID string `mapstructure:"test_run_id"`
	TenantID  string `mapstructure:"tenant_id"`
}

func (k KeyspaceConfig) Prefix() string {
	parts := []string{k.App}

	if k.TestRunID != "" {
		parts = append(parts, "test", k.TestRunID)
	} else if k.Env != "" {
		parts = append(parts, k.Env)
	}

	if k.TenantID != "" {
		parts = append(parts, "tenant", k.TenantID)
	} else {
		parts = append(parts, "tenant", "default")
	}

	return strings.Join(parts, "/")
}

func (k KeyspaceConfig) Key(parts ...string) string {
	all := append([]string{k.Prefix()}, parts...)
	return strings.Join(all, "/")
}

type LogConfig struct {
	Level log.Level `mapstructure:"level"`
}

type ServerConfig struct {
	HTTPListener   string   `mapstructure:"http_listener"`
	AllowedOrigins []string `mapstructure:"allowed_origins"`
	EnableWebUI    bool     `mapstructure:"enable_web_ui"`
}

// UIRPCFormat selects the Connect wire encoding used by the web UI client.
type UIRPCFormat string

const (
	UIRPCFormatBytes UIRPCFormat = "bytes"
	UIRPCFormatJSON  UIRPCFormat = "json"
)

func (f *UIRPCFormat) UnmarshalText(text []byte) error {
	value := UIRPCFormat(text)

	switch value {
	case UIRPCFormatBytes, UIRPCFormatJSON:
		*f = value
		return nil
	default:
		return oops.Errorf("invalid ui rpc format %q", string(text))
	}
}

// UIConfig tunes the web UI's Connect client. values are served to the SPA
// through /ui/config.json.
type UIConfig struct {
	RPCFormat  UIRPCFormat `mapstructure:"rpc_format"`
	UseHTTPGet bool        `mapstructure:"use_http_get"`
}

type MigrationExportConfig struct {
	Export bool   `mapstructure:"export"`
	Dir    string `mapstructure:"dir"`
}

// TasksConfig tunes the recurring background task cadences.
type TasksConfig struct {
	// UserPasswordExpireInterval is how often the recurring task evaluates end
	// entity password expiration. Profile-configured expiration windows are
	// enforced with at most this much additional delay
	// a non-positive interval disables the task
	UserPasswordExpireInterval time.Duration `mapstructure:"user_password_expire_interval"`
}

type CryptoConfig = appsecret.Config

type AuthConfig struct {
	Enabled                 bool                `mapstructure:"enabled"`
	ClientCertificateHeader string              `mapstructure:"client_certificate_header"`
	DefaultProvider         AuthDefaultProvider `mapstructure:"default_provider"`
}

type AuthDefaultProvider struct {
	Name                   string        `mapstructure:"name"`
	ClientId               string        `mapstructure:"client_id"` //nolint:revive // Preserve the public configuration field name and its existing serialization.
	ClientSecret           string        `mapstructure:"client_secret"`
	IssuerUrl              string        `mapstructure:"issuer_url"`      //nolint:revive // Preserve the public configuration field name and its existing serialization.
	BackchannelUrl         string        `mapstructure:"backchannel_url"` //nolint:revive // Preserve the public configuration field name and its existing serialization.
	RedirectUrl            string        `mapstructure:"redirect_url"`    //nolint:revive // Preserve the public configuration field name and its existing serialization.
	PostLogoutUrl          string        `mapstructure:"post_logout_url"` //nolint:revive // Preserve the public configuration field name and its existing serialization.
	Scopes                 []string      `mapstructure:"scopes"`
	MaxSkew                time.Duration `mapstructure:"max_skew"`
	SessionMaxInactive     time.Duration `mapstructure:"session_max_inactive"`
	SessionMaxLength       time.Duration `mapstructure:"session_max_length"`
	CreateUnknownUsers     bool          `mapstructure:"create_unknown_users"`
	CreateUnknownRoles     bool          `mapstructure:"create_unknown_roles"`
	X509DirectGrantEnabled bool          `mapstructure:"x509_direct_grant_enabled"`
	X509CertForwardHeader  string        `mapstructure:"x509_cert_forward_header"`
}

type OTELConfig struct {
	Enabled          bool          `mapstructure:"enabled"`
	ServiceName      string        `mapstructure:"service_name"`
	ServiceVersion   string        `mapstructure:"service_version"`
	CollectorAddress string        `mapstructure:"collector_address"`
	CollectorMode    CollectorMode `mapstructure:"collector_mode"`
}

type StateStoreConfigs struct {
	StateStoreConfig `mapstructure:",squash"`
	Custom           map[string]StateStoreConfig `mapstructure:"custom"`

	Validation    PurposeBinding `mapstructure:"validation"`
	Nonce         PurposeBinding `mapstructure:"nonce"`
	KeyActivation PurposeBinding `mapstructure:"key_activation"`
	Task          PurposeBinding `mapstructure:"task"`

	// PluginPending is the shared binding for runtime-plugin pending
	// transaction state (SCEP transactions, CMP pending requests, ...)
	// ttl 0 selects each plugin's built-in default
	PluginPending PurposeBinding `mapstructure:"plugin_pending"`

	// fallback for cache stores below,
	// empty means default
	Cache string `mapstructure:"cache"`

	Session PurposeBinding `mapstructure:"session"`
	Token   PurposeBinding `mapstructure:"token"`

	// local-only, so purpose binding means nothing. TTL zero does not disable,
	// will select the default
	RelyingParty    PurposeBinding `mapstructure:"relying_party"`
	OIDCBackchannel PurposeBinding `mapstructure:"oidc_backchannel"`
	Login           PurposeBinding `mapstructure:"login"`
}

type PurposeBinding struct {
	// TTL bounds entries stored for this purpose. zero is a passthrough on
	// read caches (the cache is disabled) and on required state it means
	// "no opinion", the purpose's own store decides what fits
	TTL time.Duration `mapstructure:"ttl"`
	// Config names the state store this purpose reads and writes, empty
	// resolves to the default store (or statestore.cache on the cache
	// purposes below it), any other value must be a store defined under
	// statestore.custom
	Config string `mapstructure:"config"`
}

func (s *StateStoreConfigs) Store(name string) (StateStoreConfig, bool) {
	if name == "" {
		return s.StateStoreConfig, true
	}
	custom, ok := s.Custom[name]
	if !ok {
		return StateStoreConfig{}, false
	}
	cfg := DefaultStateStoreConfig()
	_ = mergo.Merge(&cfg, custom, mergo.WithOverride)
	return cfg, true
}

func (s *StateStoreConfigs) Set(name string, cfg StateStoreConfig) {
	if name == "" {
		s.StateStoreConfig = cfg
		return
	}
	if s.Custom == nil {
		s.Custom = map[string]StateStoreConfig{}
	}
	s.Custom[name] = cfg
}

func (s *StateStoreConfigs) Names() []string {
	names := []string{""}
	for name := range s.Custom {
		names = append(names, name)
	}
	slices.Sort(names[1:])
	return names
}

func DefaultStateStoreConfigs() StateStoreConfigs {
	return StateStoreConfigs{
		StateStoreConfig: DefaultStateStoreConfig(),
		Validation:       PurposeBinding{TTL: time.Minute},
		PluginPending:    PurposeBinding{},
		Nonce:            PurposeBinding{TTL: 15 * time.Minute},
		KeyActivation:    PurposeBinding{},
		Task:             PurposeBinding{TTL: time.Minute},
		Cache:            "",

		Session: PurposeBinding{TTL: time.Minute},
		Token:   PurposeBinding{TTL: 5 * time.Minute},

		RelyingParty:    PurposeBinding{TTL: time.Hour},
		OIDCBackchannel: PurposeBinding{TTL: time.Hour},
		Login:           PurposeBinding{TTL: 10 * time.Minute},
	}
}
