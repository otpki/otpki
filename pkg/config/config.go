package config

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/go-viper/encoding/hcl"
	"github.com/go-viper/encoding/ini"
	"github.com/go-viper/encoding/javaproperties"
	"github.com/go-viper/mapstructure/v2"
	"github.com/jackc/pgx/v5"
	"github.com/joho/godotenv"
	"github.com/samber/oops"
	"github.com/spf13/viper"
)

const (
	EnvPrefix     = "OTPKI"
	EnvConfigFile = EnvPrefix + "_CONFIG_FILE"
	EnvConfigType = EnvPrefix + "_CONFIG_TYPE" // optional fallback for extensionless files

	DefaultConfigFile = "config.yaml"
	EnvSecretFile     = EnvPrefix + "_ENV_FILE"
)

// the order of precedence is:
// 1. LoadOptions.Env
// 2. LoadOptions.Values
// 3. Process environment
// 4. dotenv file parser
// 5. yaml/toml/json, etc.
// 6. default config

// only explicitly listed secret fields support the _file suffix.
var secretConfigKeys = []string{
	"crypto.encryption_password",
	"auth.default_provider.client_secret",
	"backends.postgres.url",
	"backends.postgres.password",
	"backends.redis.password",
	"backends.redis.sentinel_password",
	"backends.nats.token",
	"backends.nats.password",
	"backends.nats.user_seed",
	"backends.nats.user_jwt",
	"backends.pulsar.authentication.token",
	"backends.pulsar.authentication.password",
	"backends.pulsar.authentication.private_key",
	"backends.kafka.sasl.password",
	"backends.rabbitmq.url",
	"backends.rabbitmq.password",
	"backends.rabbitmq.sasl.password",
	"backends.aws.secret_access_key",
	"backends.aws.session_token",
}

type LoadOptions struct {
	// Values are arbitrary in-memory config values, usually from the operator CRD.
	Values map[string]any

	// Env contains env-style overrides, e.g. OTPKI_APP_ISSUANCESERVICE=true.
	Env map[string]string

	// ReadProcessEnv enables reading os.Environ().
	ReadProcessEnv bool

	// ReadConfigFile enables reading a config file from env/config options.
	ReadConfigFile bool

	// ConfigFile optionally overrides OTPKI_CONFIG_FILE.
	ConfigFile string

	// ConfigType optionally overrides OTPKI_CONFIG_TYPE.
	ConfigType string
}

func LoadConfig() (Config, error) {
	return LoadConfigWithOptions(LoadOptions{
		ReadProcessEnv: true,
		ReadConfigFile: true,
	})
}

func LoadConfigFromMap(values map[string]any) (Config, error) {
	return LoadConfigWithOptions(LoadOptions{
		Values: values,
	})
}

func LoadConfigWithOptions(opts LoadOptions) (Config, error) {
	v := viper.New()

	v.SetEnvPrefix(EnvPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	SetDefaultsFromStruct(v, "", DefaultConfig())

	// viper does not discover environment only keys during Unmarshal unless
	// they're registered. include the _file variants and dotenv location.
	if opts.ReadProcessEnv {
		if err := v.BindEnv("env_file"); err != nil {
			return Config{}, err
		}
		for _, key := range secretConfigKeys {
			if err := v.BindEnv(key + "_file"); err != nil {
				return Config{}, err
			}
		}
	}

	// track explicit settings separately from Viper defaults. defaults must
	// not conflict with a secret supplied by a file.
	explicit := make(map[string]bool)

	if opts.Values != nil {
		normalized := normalizeConfigMapKeys(opts.Values, reflect.TypeFor[Config]())
		flat := make(map[string]any)
		flattenMap("", normalized, flat)
		for key := range flat {
			explicit[key] = true
		}
		mergeConfigMap(v, normalized)
	}

	for name, value := range opts.Env {
		configKey, ok := envNameToConfigKey(name, v.AllKeys())
		if !ok {
			continue
		}
		v.Set(configKey, value)
		explicit[configKey] = true
	}

	if opts.ReadProcessEnv {
		v.AutomaticEnv()
	}

	if opts.ReadConfigFile {
		if err := readConfigFileWithOptions(v, opts); err != nil {
			return Config{}, err
		}
	}

	for _, key := range secretConfigKeys {
		for _, candidate := range []string{key, key + "_file"} {
			if v.InConfig(candidate) {
				explicit[candidate] = true
			}
			if opts.ReadProcessEnv {
				if _, ok := os.LookupEnv(configEnvName(candidate)); ok {
					explicit[candidate] = true
				}
			}
		}
	}
	if err := loadDotEnv(v, explicit); err != nil {
		return Config{}, err
	}
	if err := resolveSecretFiles(v, explicit); err != nil {
		return Config{}, err
	}

	var cfg Config
	if err := v.Unmarshal(
		&cfg,
		viper.DecodeHook(mapstructure.ComposeDecodeHookFunc(
			stringToLocationHook(),
			stringToTimeHook(time.RFC3339),
			mapstructure.StringToSliceHookFunc(","),
			mapstructure.StringToTimeDurationHookFunc(),
			textUnmarshalerHook(),
		)),
		func(dc *mapstructure.DecoderConfig) {
			dc.MatchName = configKeyMatches
		},
	); err != nil {
		return Config{}, oops.Errorf("failed to unmarshal config: %w", err)
	}

	var enterprise bool
	if !enterprise && (v.IsSet("saas") || opts.ReadProcessEnv && os.Getenv("OTPKI_SAAS_CONTROL_PLANE_URL") != "" ||
		opts.Env["OTPKI_SAAS_CONTROL_PLANE_URL"] != "") {
		return Config{}, fmt.Errorf("deployment configuration requires OTPKI Enterprise")
	}
	if !cfg.Migrations.Export && (cfg.Auth.Enabled || cfg.Crypto.EncryptionPassword != "") {
		if err := cfg.Crypto.Validate(); err != nil {
			return Config{}, err
		}
	}

	return cfg, nil
}

// WarnDefaultSecrets reports development credentials in the effective server configuration.
func (cfg Config) WarnDefaultSecrets(logger *slog.Logger) {
	defaults := DefaultConfig()
	var keys []string
	if cfg.Auth.Enabled && cfg.Auth.DefaultProvider.Name != "" &&
		cfg.Auth.DefaultProvider.ClientSecret == defaults.Auth.DefaultProvider.ClientSecret {
		keys = append(keys, "auth.default_provider.client_secret")
	}

	postgres := cfg.Backends.Postgres
	if postgres.URL != "" {
		if conn, err := pgx.ParseConfig(postgres.URL); err == nil && conn.Password == defaults.Backends.Postgres.Password {
			keys = append(keys, "backends.postgres.url")
		}
	} else if postgres.Password == defaults.Backends.Postgres.Password {
		keys = append(keys, "backends.postgres.password")
	}

	cfg.Crypto.WarnDefaultSecrets(logger, keys...)
}

// configKeyMatches lets mapstructure match snake_case tags with camelCase keys.
// Viper lowercases keys internally, so ignoring underscores is enough to make
// values such as "client_id", "clientId", and "clientid" equivalent.
func configKeyMatches(mapKey, fieldName string) bool {
	return configKeyIdentity(mapKey) == configKeyIdentity(fieldName)
}

func configKeyIdentity(key string) string {
	return strings.ReplaceAll(strings.ToLower(key), "_", "")
}

// normalizeConfigMapKeys rewrites known config keys to the exact mapstructure
// tag used by Config. this is important because Viper defaults are registered
// with snake_case keys
func normalizeConfigMapKeys(values map[string]any, targetType reflect.Type) map[string]any {
	normalized, _ := normalizeConfigValue(values, targetType).(map[string]any)
	return normalized
}

func normalizeConfigValue(value any, targetType reflect.Type) any {
	for targetType.Kind() == reflect.Pointer {
		targetType = targetType.Elem()
	}

	// HCL represents objects as lists of maps, even for a single object.
	if targetType.Kind() == reflect.Struct || targetType.Kind() == reflect.Map {
		if objects, ok := value.([]map[string]any); ok && len(objects) == 1 {
			value = objects[0]
		}
	}

	switch targetType.Kind() {
	case reflect.Struct:
		values, ok := value.(map[string]any)
		if !ok {
			return value
		}

		out := make(map[string]any, len(values))
		for key, child := range values {
			canonicalKey, childType, matched := configFieldForKey(targetType, key)
			if !matched && strings.HasSuffix(strings.ToLower(key), "_file") {
				base := key[:len(key)-len("_file")]
				if fieldName, fieldType, ok := configFieldForKey(targetType, base); ok {
					canonicalKey, childType, matched = fieldName+"_file", fieldType, true
				}
			}
			if !matched {
				out[key] = child
				continue
			}

			normalizedChild := normalizeConfigValue(child, childType)
			_, alreadySet := out[canonicalKey]
			isCanonicalKey := strings.EqualFold(key, canonicalKey)
			if !alreadySet || isCanonicalKey {
				out[canonicalKey] = normalizedChild
			}
		}
		return out

	case reflect.Slice, reflect.Array:
		values, ok := value.([]any)
		if !ok {
			return value
		}

		out := make([]any, len(values))
		for i, child := range values {
			out[i] = normalizeConfigValue(child, targetType.Elem())
		}
		return out

	case reflect.Map:
		values, ok := value.(map[string]any)
		if !ok {
			return value
		}
		out := make(map[string]any, len(values))
		for key, child := range values {
			out[key] = normalizeConfigValue(child, targetType.Elem())
		}
		return out

	default:
		return value
	}
}

func configFieldForKey(targetType reflect.Type, key string) (string, reflect.Type, bool) {
	identity := configKeyIdentity(key)

	var squashed []reflect.StructField
	for field := range targetType.Fields() {
		if !field.IsExported() {
			continue
		}

		name := mapstructureFieldName(field)
		if name == "-" {
			continue
		}
		if name == "" {
			if isSquashedField(field) {
				squashed = append(squashed, field)
				continue
			}
			name = strings.ToLower(field.Name)
		}

		if configKeyIdentity(name) == identity {
			return name, field.Type, true
		}
	}

	// own fields win over squashed embedded fields on key collisions
	for _, field := range squashed {
		if name, fieldType, ok := configFieldForKey(field.Type, key); ok {
			return name, fieldType, true
		}
	}

	return key, nil, false
}

// isSquashedField reports whether the field is embedded flat into the
// parent map (mapstructure ",squash"), so its fields share the parent's
// key space
func isSquashedField(field reflect.StructField) bool {
	for opt := range strings.SplitSeq(field.Tag.Get("mapstructure"), ",") {
		if strings.TrimSpace(opt) == "squash" {
			return true
		}
	}
	return false
}

func mergeConfigMap(v *viper.Viper, values map[string]any) {
	flat := map[string]any{}
	flattenMap("", values, flat)

	for key, value := range flat {
		v.Set(key, value)
	}
}

func flattenMap(prefix string, in map[string]any, out map[string]any) {
	for key, value := range in {
		fullKey := key
		if prefix != "" {
			fullKey = prefix + "." + key
		}

		if nested, ok := value.(map[string]any); ok {
			flattenMap(fullKey, nested, out)
			continue
		}

		out[fullKey] = value
	}
}

func configEnvName(key string) string {
	return EnvPrefix + "_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

func envNameToConfigKey(name string, keys []string) (string, bool) {
	if name == EnvSecretFile {
		return "env_file", true
	}
	// Preserve underscores inside field names such as encryption_password.
	for _, key := range keys {
		if name == configEnvName(key) {
			return key, true
		}
	}
	for _, key := range secretConfigKeys {
		if name == configEnvName(key+"_file") {
			return key + "_file", true
		}
	}
	return "", false
}

func readConfigFileWithOptions(v *viper.Viper, opts LoadOptions) error {
	configFile := strings.TrimSpace(opts.ConfigFile)
	if configFile == "" {
		configFile = strings.TrimSpace(os.Getenv(EnvConfigFile))
	}
	if configFile == "" {
		configFile = DefaultConfigFile
	}

	if _, err := os.Stat(configFile); err != nil { // #nosec G703 -- The process operator selects this configuration path through options/environment; it is not an HTTP input.
		if os.IsNotExist(err) {
			return nil
		}

		return oops.Errorf("failed to stat config file %q: %w", configFile, err)
	}

	v.SetConfigFile(configFile)

	codecs := viper.NewCodecRegistry()
	for format, codec := range map[string]viper.Codec{
		"hcl":        hcl.Codec{},
		"tfvars":     hcl.Codec{},
		"ini":        ini.Codec{},
		"properties": &javaproperties.Codec{},
		"props":      &javaproperties.Codec{},
		"prop":       &javaproperties.Codec{},
	} {
		if err := codecs.RegisterCodec(format, codec); err != nil {
			return oops.Errorf("failed to register config codec %q: %w", format, err)
		}
	}
	reader := viper.NewWithOptions(viper.WithCodecRegistry(codecs))
	reader.SetConfigFile(configFile)

	if filepath.Ext(configFile) == "" {
		configType := strings.TrimSpace(opts.ConfigType)
		if configType == "" {
			configType = strings.TrimSpace(os.Getenv(EnvConfigType))
		}
		if configType == "" {
			return oops.Errorf(
				"%s is extensionless; set %s to yaml, json, toml, hcl, ini, env, or properties",
				configFile,
				EnvConfigType,
			)
		}

		reader.SetConfigType(configType)
	}

	if err := reader.ReadInConfig(); err != nil {
		return oops.Errorf("failed to read config file %q: %w", configFile, err)
	}

	values := normalizeConfigMapKeys(reader.AllSettings(), reflect.TypeFor[Config]())
	if err := v.MergeConfigMap(values); err != nil {
		return oops.Errorf("failed to merge config file %q: %w", configFile, err)
	}

	return nil
}

func SetDefaultsFromStruct(v *viper.Viper, prefix string, s any) {
	walkDefaults(v, prefix, reflect.ValueOf(s))
}

func walkDefaults(v *viper.Viper, prefix string, rv reflect.Value) {
	if !rv.IsValid() {
		return
	}

	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return
		}
		rv = rv.Elem()
	}

	rt := rv.Type()

	if isConfigLeafType(rt) {
		v.SetDefault(prefix, rv.Interface())
		return
	}

	if rv.Kind() != reflect.Struct {
		if prefix != "" {
			v.SetDefault(prefix, rv.Interface())
		}
		return
	}

	for i := 0; i < rv.NumField(); i++ {
		field := rt.Field(i)
		value := rv.Field(i)

		if !field.IsExported() {
			continue
		}

		key := mapstructureFieldName(field)
		if key == "-" {
			continue
		}

		if key == "" && isSquashedField(field) {
			walkDefaults(v, prefix, value)
			continue
		}

		if key == "" {
			key = strings.ToLower(field.Name)
		}

		fullKey := key
		if prefix != "" {
			fullKey = prefix + "." + key
		}

		walkDefaults(v, fullKey, value)
	}
}

func mapstructureFieldName(field reflect.StructField) string {
	tag := field.Tag.Get("mapstructure")
	if tag == "" {
		return ""
	}

	name, _, _ := strings.Cut(tag, ",")
	return strings.TrimSpace(name)
}

func isConfigLeafType(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if t == reflect.TypeFor[time.Time]() {
		return true
	}

	if t == reflect.TypeFor[time.Duration]() {
		return true
	}

	if t == reflect.TypeFor[time.Location]() {
		return true
	}

	switch t.Kind() {
	case reflect.Bool,
		reflect.Int,
		reflect.Int8,
		reflect.Int16,
		reflect.Int32,
		reflect.Int64,
		reflect.Uint,
		reflect.Uint8,
		reflect.Uint16,
		reflect.Uint32,
		reflect.Uint64,
		reflect.Float32,
		reflect.Float64,
		reflect.String,
		reflect.Slice,
		reflect.Array,
		reflect.Map:
		return true
	default:
		return false
	}
}

func loadDotEnv(v *viper.Viper, explicit map[string]bool) error {
	path := v.GetString("env_file")
	if path == "" {
		return nil
	}

	values, err := godotenv.Read(path)
	if err != nil {
		return fmt.Errorf("read env_file %q: %w", path, err)
	}
	for _, key := range secretConfigKeys {
		for _, candidate := range []string{key, key + "_file"} {
			name := configEnvName(candidate)
			value, ok := values[name]
			if !ok {
				continue
			}
			if explicit[candidate] {
				return fmt.Errorf("%s is configured both in dotenv and another source", name)
			}
			v.Set(candidate, value)
			explicit[candidate] = true
		}
	}
	return nil
}

func resolveSecretFiles(v *viper.Viper, explicit map[string]bool) error {
	for _, key := range secretConfigKeys {
		fileKey := key + "_file"
		if !explicit[fileKey] {
			continue
		}
		if explicit[key] {
			return fmt.Errorf("%s and %s cannot both be configured", key, fileKey)
		}

		path := v.GetString(fileKey)
		if path == "" {
			return fmt.Errorf("%s cannot be empty", fileKey)
		}
		data, err := os.ReadFile(path) //nolint:gosec
		if err != nil {
			return fmt.Errorf("read %s at %q: %w", fileKey, path, err)
		}
		v.Set(key, string(data))
	}
	return nil
}
