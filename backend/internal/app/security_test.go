package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ─── XSS: sanitizeInput ─────────────────────────────────────────────────────

func TestSanitizeInput(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"script tag", `<script>alert('FN')</script>`,
			`&lt;script&gt;alert(&#39;FN&#39;)&lt;/script&gt;`},
		{"img onerror", `<img src=x onerror=alert(1)>`, `&lt;img src=x onerror=alert(1)&gt;`},
		{"quotes", `"><svg/onload=alert(1)>`, `&#34;&gt;&lt;svg/onload=alert(1)&gt;`},
		{"trim spaces", "   Alice  ", "Alice"},
		{"plain text untouched", "Jaouhar", "Jaouhar"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeInput(tc.in); got != tc.want {
				t.Errorf("sanitizeInput(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// The payload sent through the real signup endpoint must be stored escaped.
func TestRegisterStoresEscapedXSSPayload(t *testing.T) {
	env := newTestEnv(t)
	u := env.register("xss@test.com", "<script>alert('FN')</script>", "Test", "public")

	stored := env.queryString(`SELECT first_name FROM users WHERE id = ?`, u.ID)
	if strings.Contains(stored, "<script>") {
		t.Fatalf("raw <script> tag stored in database: %q", stored)
	}
	if !strings.Contains(stored, "&lt;script&gt;") {
		t.Fatalf("expected escaped payload in database, got %q", stored)
	}
}

// ─── Passwords: bcrypt ──────────────────────────────────────────────────

func TestPasswordIsHashedWithBcrypt(t *testing.T) {
	env := newTestEnv(t)
	u := env.register("hash@test.com", "Ada", "Lovelace", "public")

	hash := env.queryString(`SELECT password_hash FROM users WHERE id = ?`, u.ID)
	if hash == "Password123!" {
		t.Fatal("password stored in clear text")
	}
	if !strings.HasPrefix(hash, "$2a$") && !strings.HasPrefix(hash, "$2b$") {
		t.Fatalf("not a bcrypt hash: %q", hash)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte("Password123!")); err != nil {
		t.Fatalf("hash does not match the original password: %v", err)
	}
}

// ─── Authentication: login, session, SQL injection ────────────────────────

func TestLoginWrongPasswordIsRejected(t *testing.T) {
	env := newTestEnv(t)
	env.register("login@test.com", "Ada", "Lovelace", "public")

	rec := env.postJSON("/api/auth/login", creds("login@test.com", "wrong-password"), nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			t.Fatal("a session cookie was created for a failed login")
		}
	}
}

func TestLoginSQLInjectionIsRejected(t *testing.T) {
	env := newTestEnv(t)
	env.register("victim@test.com", "Ada", "Lovelace", "public")

	rec := env.postJSON("/api/auth/login", creds("' OR '1'='1", "' OR '1'='1"), nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("SQL injection payload: status = %d, want 401", rec.Code)
	}
}

func TestMeRequiresSession(t *testing.T) {
	env := newTestEnv(t)
	if rec := env.get("/api/auth/me", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestSessionCookieFlags(t *testing.T) {
	env := newTestEnv(t)
	u := env.register("cookie@test.com", "Ada", "Lovelace", "public")

	if !u.Cookie.HttpOnly {
		t.Error("session cookie must be HttpOnly (not readable from JavaScript)")
	}
	if u.Cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("SameSite = %v, want Lax (CSRF mitigation)", u.Cookie.SameSite)
	}
	if u.Cookie.Path != "/" {
		t.Errorf("Path = %q, want /", u.Cookie.Path)
	}
}

// ─── Rate limiting ───────────────────────────────────────────────────────────

func TestRateLimiterBlocksAfterMax(t *testing.T) {
	rl := newRateLimiter(3, time.Minute)
	for i := 1; i <= 3; i++ {
		if !rl.allow("1.2.3.4") {
			t.Fatalf("request %d should be allowed", i)
		}
	}
	if rl.allow("1.2.3.4") {
		t.Fatal("4th request within the window must be blocked")
	}
	if !rl.allow("5.6.7.8") {
		t.Fatal("another IP must not be affected")
	}
}

func TestRateLimiterWindowExpires(t *testing.T) {
	rl := newRateLimiter(1, 50*time.Millisecond)
	if !rl.allow("ip") || rl.allow("ip") {
		t.Fatal("expected: first allowed, second blocked")
	}
	time.Sleep(80 * time.Millisecond)
	if !rl.allow("ip") {
		t.Fatal("request must be allowed again once the window has expired")
	}
}

// 10 attempts per minute per IP are allowed, the 11th returns 429 + Retry-After.
func TestLoginEndpointReturns429AfterTenAttempts(t *testing.T) {
	env := newTestEnv(t)
	body := creds("nobody@test.com", "bad-password")

	for i := 1; i <= 10; i++ {
		if rec := env.postJSON("/api/auth/login", body, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want 401", i, rec.Code)
		}
	}
	rec := env.postJSON("/api/auth/login", body, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 11: status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "60" {
		t.Errorf("Retry-After = %q, want 60", rec.Header().Get("Retry-After"))
	}
}

// ─── CORS and security headers ────────────────────────────────────────────

func TestCORSAllowsOnlyWhitelistedOrigins(t *testing.T) {
	env := newTestEnv(t)

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	rec := env.do(req, nil)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Errorf("whitelisted origin: Allow-Origin = %q", got)
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Error("credentials must be allowed for the whitelisted origin")
	}

	req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = env.do(req, nil)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("foreign origin must not be allowed, got %q", got)
	}
}

func TestSecurityHeadersArePresent(t *testing.T) {
	env := newTestEnv(t)
	rec := env.get("/api/health", nil)

	want := map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "strict-origin-when-cross-origin",
	}
	for h, v := range want {
		if got := rec.Header().Get(h); got != v {
			t.Errorf("%s = %q, want %q", h, got, v)
		}
	}
}

// ─── Avatar upload: the real file type is validated ────────────────────

func TestRegisterRejectsNonImageAvatar(t *testing.T) {
	env := newTestEnv(t)
	req := multipartRequest("/api/auth/register", map[string]string{
		"email": "avatar@test.com", "password": "Password123!",
		"first_name": "Ada", "last_name": "Lovelace", "date_of_birth": "2000-01-31",
	}, "avatar", "evil.png", []byte("<?php echo 'not an image'; ?>"))

	rec := env.do(req, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (file content is not an image)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "JPEG, PNG or GIF") {
		t.Errorf("unexpected error message: %s", rec.Body.String())
	}
}
