package authenticators

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/otpki/otpki-pkg/log"
	cookieHelper "github.com/otpki/otpki/pkg/api/cookie"
	"github.com/otpki/otpki/pkg/config"
	oidcCookieHelper "github.com/zitadel/oidc/v4/pkg/http"
	"golang.org/x/crypto/hkdf"
)

const (
	// loginCookieMaxAgeFallback bounds the login-flow cookie when
	// statestore.login.ttl is unset. the cookie and the sealed login state
	// it carries share one bound so a configured ttl extends both
	loginCookieMaxAgeFallback = 10 * time.Minute
	sessionCookieName         = "session"

	// sessionCookieChunkedPrefix is stored in the base session cookie when the
	// sealed payload is split across numbered chunk cookies. it can never
	// collide with a sealed payload, which is pure base64url
	sessionCookieChunkedPrefix = "chunks:"
	// sessionCookieChunkSize bounds each chunk's encoded value under the
	// ~4KB per-cookie browser limit (securecookie refuses encodings >4096B).
	// securecookie serializes the value with two base64 passes, so a 2000-byte
	// chunk encodes to ~3600 bytes
	sessionCookieChunkSize = 2000
	// sessionCookieMaxChunks bounds the assembled sealed payload (~16KB)
	sessionCookieMaxChunks = 8
)

var (
	// Only used for oidc lib exchange. Forced to use oidc lib because they didn't use an interface.
	loginCookieHandler *oidcCookieHelper.CookieHandler

	// Checked and set on every request
	sessionCookieHandler *cookieHelper.Handler

	// loginTimeout bounds how long a sealed login state stays valid. set
	// from ttls.login by initCookieSecrets
	loginTimeout time.Duration

	cookieInitOnce sync.Once
)

func initCookieSecrets(conf config.Config, _ log.Logger) {
	cookieInitOnce.Do(func() {
		secret, err := conf.SessionKey()
		if err != nil {
			panic(err)
		}
		hashKey := deriveCookieKey(secret, "otpki session cookie hash")
		blockKey := deriveCookieKey(secret, "otpki session cookie block")
		loginTimeout = conf.StateStores.Login.TTL
		if loginTimeout <= 0 {
			loginTimeout = loginCookieMaxAgeFallback
		}
		loginCookieHandler = oidcCookieHelper.NewCookieHandler(hashKey, blockKey, oidcCookieHelper.WithMaxAge(int(loginTimeout.Seconds())))
		sessionCookieHandler = cookieHelper.NewCookieHandler(hashKey, blockKey)
		sealer = newSessionSealer(secret)
	})
}

func deriveCookieKey(secret []byte, info string) []byte {
	h := hkdf.New(sha256.New, secret, nil, []byte(info))
	key := make([]byte, 32)
	if _, err := h.Read(key); err != nil {
		panic(err)
	}
	return key
}

func sessionChunkCookieName(i int) string {
	return sessionCookieName + "." + strconv.Itoa(i)
}

// collectSessionCookies returns the base session cookie plus every presented
// chunk cookie. nil when no session cookie was sent.
func collectSessionCookies(r *http.Request) []*http.Cookie {
	base, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil
	}
	cookies := []*http.Cookie{base}
	for _, c := range r.Cookies() {
		idx, ok := strings.CutPrefix(c.Name, sessionCookieName+".")
		if !ok {
			continue
		}
		if _, err := strconv.Atoi(idx); err == nil {
			cookies = append(cookies, c)
		}
	}
	return cookies
}

// readSessionPayload decodes the sealed session payload, reassembling chunk
// cookies when the base cookie carries a chunks:N marker
func readSessionPayload(r *http.Request) (string, error) {
	base, err := sessionCookieHandler.CheckCookie(r, sessionCookieName)
	if err != nil {
		return "", err
	}
	countStr, chunked := strings.CutPrefix(base, sessionCookieChunkedPrefix)
	if !chunked {
		return base, nil
	}
	n, err := strconv.Atoi(countStr)
	if err != nil || n <= 0 || n > sessionCookieMaxChunks {
		return "", errors.New("invalid session chunk count")
	}
	var sb strings.Builder
	for i := range n {
		chunk, err := sessionCookieHandler.CheckCookie(r, sessionChunkCookieName(i))
		if err != nil {
			return "", err
		}
		sb.WriteString(chunk)
	}
	return sb.String(), nil
}

// writeSessionCookies encodes the sealed payload into the cookies to send: a
// single base cookie when it fits, otherwise a chunks:N marker plus numbered
// chunk cookies. chunk cookies present in the request but not rewritten are
// expired so a shrinking session does not leave stale chunks behind
func writeSessionCookies(r *http.Request, payload string) ([]*http.Cookie, error) {
	if c, err := sessionCookieHandler.CreateCookie(sessionCookieName, payload); err == nil {
		return append([]*http.Cookie{c}, tombstonePresentedChunks(r, 0)...), nil
	}
	if len(payload) > sessionCookieChunkSize*sessionCookieMaxChunks {
		return nil, fmt.Errorf("session payload too large for chunked cookies: %d bytes", len(payload))
	}
	n := (len(payload) + sessionCookieChunkSize - 1) / sessionCookieChunkSize
	marker, err := sessionCookieHandler.CreateCookie(sessionCookieName, sessionCookieChunkedPrefix+strconv.Itoa(n))
	if err != nil {
		return nil, err
	}
	cookies := []*http.Cookie{marker}
	for i := range n {
		c, err := sessionCookieHandler.CreateCookie(sessionChunkCookieName(i), payload[i*sessionCookieChunkSize:min((i+1)*sessionCookieChunkSize, len(payload))])
		if err != nil {
			return nil, err
		}
		cookies = append(cookies, c)
	}
	return append(cookies, tombstonePresentedChunks(r, n)...), nil
}

// tombstonePresentedChunks expires chunk slots [from, max) that the request
// actually carried, leaving absent cookies untouched
func tombstonePresentedChunks(r *http.Request, from int) []*http.Cookie {
	var cookies []*http.Cookie
	for i := from; i < sessionCookieMaxChunks; i++ {
		if _, err := r.Cookie(sessionChunkCookieName(i)); err != nil {
			continue
		}
		if c, err := sessionCookieHandler.CreateBadCookie(sessionChunkCookieName(i)); err == nil {
			cookies = append(cookies, c)
		}
	}
	return cookies
}

// deleteSessionCookies expires the base cookie and every chunk slot
func deleteSessionCookies() []*http.Cookie {
	bad, _ := sessionCookieHandler.CreateBadCookie(sessionCookieName)
	cookies := []*http.Cookie{bad}
	for i := range sessionCookieMaxChunks {
		if c, err := sessionCookieHandler.CreateBadCookie(sessionChunkCookieName(i)); err == nil {
			cookies = append(cookies, c)
		}
	}
	return cookies
}
