package authenticators

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/google/uuid"
	authsdk "github.com/otpki/otpki/pkg/sdk/auth"
)

// sessionPayload is the decrypted content of the session cookie. the refresh
// token is the session credential: any instance that shares the session
// secret can run a refresh grant against the provider, introspect the fresh
// access token, and rebuild a local session without any shared session
// store. access and id tokens are never written to new cookies. the fields
// remain for cookies sealed before this change, providers that do not issue
// refresh tokens, and transient refresh responses
type sessionPayload struct {
	ProviderID   uuid.UUID `json:"p"`
	AccessToken  string    `json:"at,omitempty"`
	RefreshToken string    `json:"rt,omitempty"`
	IDToken      string    `json:"it,omitempty"`
	Origin       string    `json:"o,omitempty"`
	IssuedAt     time.Time `json:"iat"`
}

// sessionSealer encrypts browser-carried state (session cookie payloads and
// OIDC login state) with AES-256-GCM using a key derived from the environment
// encryption password. This derivation needs no database, so IS, ES and VS can
// share sessions while keeping session keys separate from stored data keys.
type sessionSealer struct {
	gcm cipher.AEAD
}

func newSessionSealer(secret []byte) *sessionSealer {
	block, err := aes.NewCipher(deriveCookieKey(secret, "otpki session seal"))
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return &sessionSealer{gcm: gcm}
}

// package-level sealer installed by initCookieSecrets
var sealer *sessionSealer

// seal encrypts and encodes plaintext into an opaque versioned token
func (s *sessionSealer) seal(plaintext []byte) (string, error) {
	nonce := make([]byte, s.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(s.gcm.Seal(nonce, nonce, plaintext, nil)), nil
}

// open decodes and decrypts a sealed token
func (s *sessionSealer) open(token string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, err
	}
	if len(raw) < s.gcm.NonceSize() {
		return nil, errors.New("payload too short")
	}
	return s.gcm.Open(nil, raw[:s.gcm.NonceSize()], raw[s.gcm.NonceSize():], nil)
}

// gzip keeps the sealed cookie inside the ~4kb browser limit. provider
// tokens are JWTs that compress well
func gzipCompress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gzipDecompress(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return io.ReadAll(io.LimitReader(r, 1<<20))
}

func sealSessionPayload(p *sessionPayload) (string, error) {
	data, err := json.Marshal(p) // #nosec G117 -- Session credentials are serialized only for compression and AES-GCM sealing below; plaintext JSON is never returned to the browser.
	if err != nil {
		return "", err
	}
	compressed, err := gzipCompress(data)
	if err != nil {
		return "", err
	}
	return sealer.seal(compressed)
}

func openSessionPayload(value string) (*sessionPayload, error) {
	raw, err := sealer.open(value)
	if err != nil {
		return nil, err
	}
	data, err := gzipDecompress(raw)
	if err != nil {
		return nil, err
	}
	var p sessionPayload
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if p.ProviderID == uuid.Nil || (p.AccessToken == "" && p.RefreshToken == "") {
		return nil, errors.New("invalid session payload")
	}
	return &p, nil
}

// sessionFingerprint is the local store key for a sealed cookie. stable for a
// given payload regardless of which instance produced the encryption
func sessionFingerprint(cookieValue string) string {
	sum := sha256.Sum256([]byte(cookieValue))
	return hex.EncodeToString(sum[:])
}

// sealedLoginState is the self-contained OIDC `state` parameter. LoginState
// carries no secrets, sealing gives integrity and confidentiality so the
// callback can be served by any instance without a shared login store. the
// nonce keeps concurrent logins for the same provider/destination distinct
type sealedLoginState struct {
	authsdk.LoginState
	IssuerURL string    `json:"issuer"`
	ClientID  string    `json:"client_id"`
	Nonce     string    `json:"nonce"`
	IssuedAt  time.Time `json:"iat"`
}

func sealLoginState(state *sealedLoginState) (string, error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	return sealer.seal(raw)
}

func openLoginState(encoded string) (*sealedLoginState, error) {
	raw, err := sealer.open(encoded)
	if err != nil {
		return nil, err
	}
	var state sealedLoginState
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, err
	}
	if state.ProviderID == uuid.Nil || state.Nonce == "" || state.IssuerURL == "" || state.ClientID == "" {
		return nil, errors.New("invalid login state")
	}
	if state.IssuedAt.IsZero() || state.IssuedAt.After(time.Now().Add(time.Minute)) || time.Since(state.IssuedAt) > loginTimeout {
		return nil, errors.New("login state expired")
	}
	return &state, nil
}

func newSealedLoginState(ls *authsdk.LoginState) (*sealedLoginState, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &sealedLoginState{
		LoginState: *ls,
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		IssuedAt:   time.Now(),
	}, nil
}
