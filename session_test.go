package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// setKeys sets the package keys for a test and restores them afterwards.
func setKeys(t *testing.T, hmacKey, secretKey []byte) {
	t.Helper()
	oldHMAC, oldSecret := HMACKey, SecretKey
	t.Cleanup(func() { HMACKey, SecretKey = oldHMAC, oldSecret })
	HMACKey, SecretKey = hmacKey, secretKey
}

// requestWithCookie returns a request carrying the session cookie with value v.
func requestWithCookie(v string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: SessionName, Value: v})
	return r
}

// sessionCookie returns the session cookie set on the recorder, or nil.
func sessionCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == SessionName {
			return c
		}
	}
	return nil
}

// TestCheckKeys tests that invalid keys are rejected.
func TestCheckKeys(t *testing.T) {
	valid := RandomToken(32)
	tests := []struct {
		name      string
		hmac      []byte
		secret    []byte
		wantValid bool
	}{
		{"valid", valid, valid, true},
		{"long hmac", RandomToken(64), valid, true},
		{"empty secret", valid, []byte{}, false},
		{"nil hmac", nil, valid, false},
		{"short secret", valid, RandomToken(16), false},
		{"long secret", valid, RandomToken(64), false},
		{"short hmac", RandomToken(1), valid, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setKeys(t, tt.hmac, tt.secret)
			err := CheckKeys()
			if tt.wantValid && err != nil {
				t.Errorf("CheckKeys() = %v, want nil", err)
			}
			if !tt.wantValid && !errors.Is(err, ErrNotConfigured) {
				t.Errorf("CheckKeys() = %v, want ErrNotConfigured", err)
			}
		})
	}
}

// TestSessionInvalidKeys tests that Session returns an error if keys are not set.
func TestSessionInvalidKeys(t *testing.T) {
	setKeys(t, nil, nil)
	s, err := Session(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if !errors.Is(err, ErrNotConfigured) {
		t.Errorf("Session() err = %v, want ErrNotConfigured", err)
	}
	if s == nil {
		t.Errorf("Session() returned nil session")
	}
}

// TestSessionNoCookie tests that a missing or bad cookie gives a blank session and no error.
func TestSessionNoCookie(t *testing.T) {
	setKeys(t, RandomToken(32), RandomToken(32))

	requests := map[string]*http.Request{
		"no cookie":      httptest.NewRequest("GET", "/", nil),
		"garbage cookie": requestWithCookie("not-a-valid-session"),
	}
	for name, r := range requests {
		t.Run(name, func(t *testing.T) {
			s, err := Session(httptest.NewRecorder(), r)
			if err != nil {
				t.Fatalf("Session() err = %v, want nil", err)
			}
			if v := s.Get(SessionUserKey); v != "" {
				t.Errorf("Get(%q) = %q, want blank", SessionUserKey, v)
			}
		})
	}
}

// TestSessionRoundTrip tests that saved values are read back, and tampered cookies are rejected.
func TestSessionRoundTrip(t *testing.T) {
	setKeys(t, RandomToken(32), RandomToken(32))

	s, err := Session(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	s.Set(SessionUserKey, "42")
	w := httptest.NewRecorder()
	if err := s.Save(w); err != nil {
		t.Fatalf("Save() err = %v", err)
	}
	c := sessionCookie(w)
	if c == nil {
		t.Fatal("Save() set no session cookie")
	}

	// Read the value back from the cookie
	got, err := SessionGet(requestWithCookie(c.Value))
	if err != nil {
		t.Fatalf("SessionGet() err = %v", err)
	}
	if v := got.Get(SessionUserKey); v != "42" {
		t.Errorf("Get(%q) = %q, want 42", SessionUserKey, v)
	}

	// Change one character of the cookie and check it is rejected
	b := []byte(c.Value)
	b[len(b)/2] ^= 1
	got, err = SessionGet(requestWithCookie(string(b)))
	if err == nil {
		t.Errorf("SessionGet() with tampered cookie err = nil, want error")
	}
	if v := got.Get(SessionUserKey); v != "" {
		t.Errorf("tampered cookie Get(%q) = %q, want blank", SessionUserKey, v)
	}
}

// TestAuthenticityTokenInvalidKeys tests that AuthenticityToken returns an error if keys are not set.
func TestAuthenticityTokenInvalidKeys(t *testing.T) {
	setKeys(t, RandomToken(32), RandomToken(16))
	token, err := AuthenticityToken(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if err == nil {
		t.Errorf("AuthenticityToken() err = nil, want error")
	}
	if token != "" {
		t.Errorf("AuthenticityToken() token = %q, want blank", token)
	}
}

// TestAuthenticityTokenRoundTrip tests that a token is accepted on the next request.
func TestAuthenticityTokenRoundTrip(t *testing.T) {
	setKeys(t, RandomToken(32), RandomToken(32))

	w := httptest.NewRecorder()
	token, err := AuthenticityToken(w, httptest.NewRequest("GET", "/", nil))
	if err != nil {
		t.Fatalf("AuthenticityToken() err = %v", err)
	}
	c := sessionCookie(w)
	if c == nil {
		t.Fatal("AuthenticityToken() set no session cookie")
	}

	if err := CheckAuthenticityToken(token, requestWithCookie(c.Value)); err != nil {
		t.Errorf("CheckAuthenticityToken() err = %v, want nil", err)
	}
}

// TestNewSessionDropsPlantedSecret tests that a session started with NewSession
// does not keep an authenticity token secret from the session cookie on the request.
func TestNewSessionDropsPlantedSecret(t *testing.T) {
	setKeys(t, RandomToken(32), RandomToken(32))

	// Plant a session with a known secret, as an attacker might
	planted := NewSession()
	planted.Set(SessionTokenKey, "planted-secret")
	w := httptest.NewRecorder()
	if err := planted.Save(w); err != nil {
		t.Fatalf("Save() err = %v", err)
	}
	c := sessionCookie(w)
	if c == nil {
		t.Fatal("Save() set no session cookie")
	}

	// Log in with a new session, as a login handler should
	s := NewSession()
	s.Set(SessionUserKey, "42")
	w = httptest.NewRecorder()
	if err := s.Save(w); err != nil {
		t.Fatalf("Save() err = %v", err)
	}

	got, err := SessionGet(requestWithCookie(sessionCookie(w).Value))
	if err != nil {
		t.Fatalf("SessionGet() err = %v", err)
	}
	if v := got.Get(SessionUserKey); v != "42" {
		t.Errorf("Get(%q) = %q, want 42", SessionUserKey, v)
	}
	if v := got.Get(SessionTokenKey); v == "planted-secret" {
		t.Errorf("planted authenticity token secret kept after login")
	}

	// Session on the same request would have kept the planted secret
	old, err := Session(httptest.NewRecorder(), requestWithCookie(c.Value))
	if err != nil {
		t.Fatal(err)
	}
	if v := old.Get(SessionTokenKey); v != "planted-secret" {
		t.Errorf("Session() Get(%q) = %q, want planted-secret", SessionTokenKey, v)
	}
}
