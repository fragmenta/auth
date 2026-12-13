package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// This secure cookie code is based on Gorilla secure cookie
// but with mandatory AES-GCM encryption.

// MaxAge is the age in seconds of a cookie before it expires, default 7 days.
// It sets both the browser cookie expiry and the server-side age limit on decode.
// If set to 0, the cookie lasts for the browser session and has no server-side limit.
var MaxAge = 86400 * 7

// MaxCookieSize is the maximum length of a cookie in bytes, defaults to 4096.
var MaxCookieSize = 4096

// HMACKey is a 32 byte key for generating HMAC distinct from SecretKey.
var HMACKey []byte

// SecretKey is a 32 byte key for encrypting content with AES-GCM.
var SecretKey []byte

// SessionName is the name of the ssions.
var SessionName = "fragmenta_session"

// SessionUserKey is the session user key.
var SessionUserKey = "user_id"

// SessionTokenKey is the session token key.
var SessionTokenKey = "authenticity_token"

// SecureCookies is true if we use secure https cookies.
// This should be set to true in production, so that the session cookie
// is only ever sent over https. It defaults to false for local development over http.
var SecureCookies = false

// SameSite sets the SameSite attribute of the session cookie, defaults to Lax.
var SameSite = http.SameSiteLaxMode

// ErrNotConfigured is returned when HMACKey or SecretKey are missing or invalid.
var ErrNotConfigured = errors.New("auth: keys not configured")

// CheckKeys returns an error if HMACKey or SecretKey are not set to valid keys.
// Apps should call this on startup after setting the keys, and refuse to start if it fails.
func CheckKeys() error {
	if len(SecretKey) != 32 {
		return fmt.Errorf("%w: SecretKey must be 32 bytes, got %d", ErrNotConfigured, len(SecretKey))
	}
	if len(HMACKey) < 32 {
		return fmt.Errorf("%w: HMACKey must be at least 32 bytes, got %d", ErrNotConfigured, len(HMACKey))
	}
	return nil
}

// SessionStore is the interface for a session store.
type SessionStore interface {
	Get(string) string
	Set(string, string)
	Load(request *http.Request) error
	Save(http.ResponseWriter) error
	Clear(http.ResponseWriter)
}

// CookieSessionStore is a concrete version of SessionStore,
// which stores the information encrypted in cookies.
type CookieSessionStore struct {
	values map[string]string
}

// Session loads the current session or returns a new blank session.
// A missing or invalid cookie is not an error, but missing or invalid keys are.
func Session(writer http.ResponseWriter, request *http.Request) (SessionStore, error) {

	if err := CheckKeys(); err != nil {
		return NewSession(), err
	}

	// Ignore errors loading the cookie, and start a new session instead
	s, _ := SessionGet(request)
	return s, nil
}

// NewSession returns a new blank session, ignoring any session cookie on the request.
// Use it instead of Session when logging a user in, so that values from before login,
// such as the authenticity token secret, are not kept.
func NewSession() *CookieSessionStore {
	return &CookieSessionStore{
		values: make(map[string]string, 0),
	}
}

// SessionGet loads the current session (if any)
func SessionGet(request *http.Request) (SessionStore, error) {

	// Return the current session store from cookie or a new one if none found
	s := NewSession()

	if err := CheckKeys(); err != nil {
		return s, err
	}

	if len(SessionTokenKey) == 0 {
		return s, errors.New("auth: session token key not set")
	}

	// Check if the session exists and load it
	err := s.Load(request)
	if err != nil {
		return s, fmt.Errorf("auth: error loading session: %s", err) // return blank session if none found
	}

	return s, nil
}

// ClearSession clears the current session cookie, and drops any other cookies set on this response.
// Use Clear on a session store instead to remove only the session cookie.
func ClearSession(w http.ResponseWriter) {
	// Deliberately delete ALL Set-Cookie headers on this response, not just the session cookie.
	// This is called on failure (logout, an invalid session or a failed check), so no cookie
	// set earlier in handling this request should reach the browser, and the only cookie
	// sent is the one below which removes the session.
	w.Header().Del("Set-Cookie")

	cookie := &http.Cookie{
		Name:     SessionName,
		Value:    "",
		MaxAge:   -1,
		Path:     "/",
		HttpOnly: true,
		Secure:   SecureCookies,
		SameSite: SameSite,
	}

	http.SetCookie(w, cookie)
}

// Get a value from the session.
func (s *CookieSessionStore) Get(key string) string {
	return s.values[key]
}

// Set a value in the session, this does not save to the cookie.
func (s *CookieSessionStore) Set(key string, value string) {
	s.values[key] = value
}

// Load the session from cookie.
func (s *CookieSessionStore) Load(request *http.Request) error {

	// Return if session name not defined
	if SessionName == "" {
		return fmt.Errorf("auth: error session_name not set")
	}

	cookie, err := request.Cookie(SessionName)
	if err != nil {
		return fmt.Errorf("auth: error getting cookie: %s", err)
	}

	// Read the encrypted values back out into our values in the session.
	err = s.Decode(SessionName, HMACKey, SecretKey, cookie.Value, &s.values)
	if err != nil {
		return fmt.Errorf("auth: error decoding session: %s", err)
	}

	return nil
}

// Save the session to a cookie.
func (s *CookieSessionStore) Save(writer http.ResponseWriter) error {

	// Return error if session name not defined
	if SessionName == "" {
		return fmt.Errorf("auth: error session_name not set")
	}

	encrypted, err := s.Encode(SessionName, s.values, HMACKey, SecretKey)
	if err != nil {
		return fmt.Errorf("auth: error encoding session: %s", err)
	}

	cookie := &http.Cookie{
		Name:     SessionName,
		Value:    encrypted,
		HttpOnly: true,
		Secure:   SecureCookies,
		SameSite: SameSite,
		Path:     "/",
		MaxAge:   MaxAge,
	}

	http.SetCookie(writer, cookie)

	return nil
}

// Clear the session values from the cookie.
func (s *CookieSessionStore) Clear(writer http.ResponseWriter) {
	cookie := &http.Cookie{
		Name:     SessionName,
		Value:    "",
		MaxAge:   -1,
		Path:     "/",
		HttpOnly: true,
		Secure:   SecureCookies,
		SameSite: SameSite,
	}

	http.SetCookie(writer, cookie)
}

// Encode a given value in the session cookie.
func (s *CookieSessionStore) Encode(name string, value interface{}, hashKey []byte, secretKey []byte) (string, error) {

	if name == "" {
		return "", errors.New("auth: encode name not set")
	}
	if len(secretKey) != 32 || len(hashKey) < 32 {
		return "", ErrNotConfigured
	}

	// Serialize
	b, err := serialize(value)
	if err != nil {
		return "", fmt.Errorf("auth: error serializing value: %s", err)
	}

	// Encrypt with AES/GCM
	b, err = Encrypt(b, secretKey)
	if err != nil {
		return "", fmt.Errorf("auth: error encrypting value: %s", err)
	}

	// Encode to base64
	b = encodeBase64(b)

	// Note Encrypt above also verifies now with GCM.
	// Create MAC for "name|date|value". Extra pipe unused.
	now := time.Now().UTC().Unix()
	b = []byte(fmt.Sprintf("%s|%d|%s|", name, now, b))
	mac := CreateMAC(hmac.New(sha256.New, hashKey), b[:len(b)-1])

	// Append mac, remove name
	b = append(b, mac...)[len(name)+1:]

	// Encode to base64 again
	b = encodeBase64(b)

	// Check length when encoded
	if MaxCookieSize != 0 && len(b) > MaxCookieSize {
		return "", fmt.Errorf("auth: error len over max cookie size: %d", MaxCookieSize)
	}

	// Done, convert to string and return
	return string(b), nil
}

// Decode the value in the session cookie.
func (s *CookieSessionStore) Decode(name string, hashKey []byte, secretKey []byte, value string, dst interface{}) error {

	if name == "" {
		return errors.New("auth: decode name not set")
	}
	if len(secretKey) != 32 || len(hashKey) < 32 {
		return ErrNotConfigured
	}

	if MaxCookieSize != 0 && len(value) > MaxCookieSize {
		return errors.New("auth: cookie value is too long")
	}

	// Decode from base64
	b, err := decodeBase64([]byte(value))
	if err != nil {
		return fmt.Errorf("auth: error decoding base 64 value: %s", err)
	}

	// Verify MAC - value is "date|value|mac"
	parts := bytes.SplitN(b, []byte("|"), 3)
	if len(parts) != 3 {
		return errors.New("auth: MAC invalid")
	}
	h := hmac.New(sha256.New, hashKey)
	b = append([]byte(name+"|"), b[:len(b)-len(parts[2])-1]...)
	err = VerifyMAC(h, b, parts[2])
	if err != nil {
		return err
	}

	// Verify date ranges
	timestamp, err := strconv.ParseInt(string(parts[0]), 10, 64)
	if err != nil {
		return errors.New("auth: timestamp invalid")
	}
	now := time.Now().UTC().Unix()
	if MaxAge != 0 && timestamp < now-int64(MaxAge) {
		return errors.New("auth: timestamp expired")
	}

	// Decode from base64
	b, err = decodeBase64(parts[1])
	if err != nil {
		return fmt.Errorf("auth: error decoding value: %s", err)
	}

	// Derypt with AES
	b, err = Decrypt(b, secretKey)
	if err != nil {
		return fmt.Errorf("auth: error decrypting value: %s", err)
	}

	// Deserialize
	err = deserialize(b, dst)
	if err != nil {
		return fmt.Errorf("auth: error deserializing value: %s", err)
	}

	// Done.
	return nil
}
