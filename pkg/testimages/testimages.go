// Package testimages pins the container images used by integration tests so
// that version bumps happen in one place.
package testimages

const (
	// LowkeyVault emulates Azure Key Vault.
	LowkeyVault = "nagyesta/lowkey-vault:7.4.30-ubi10-minimal"

	Vault   = "hashicorp/vault:1.21.4"
	OpenBao = "openbao/openbao:2.7.0"

	// LocalStack emulates AWS SNS and SQS. Releases after 4.14.0 require a
	// LOCALSTACK_AUTH_TOKEN license, so this is pinned to the last free
	// version; alternatives such as motoserver/moto can replace it.
	LocalStack = "localstack/localstack:4.14.0"

	// Moto emulates AWS services; the standalone server listens on 5000/tcp.
	Moto = "motoserver/moto:5.2.7"

	NATS = "nats:2.15.3-alpine"

	Pulsar = "apachepulsar/pulsar:4.2.5"

	RabbitMQ = "rabbitmq:4.4.1-alpine"

	// Redis is used by anchor backends; RedisAlpine by pulse backends.
	Redis       = "redis:8"
	RedisAlpine = "redis:8-alpine"

	Redpanda = "docker.redpanda.com/redpandadata/redpanda:v26.3.2"
)
