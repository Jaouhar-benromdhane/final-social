package app

import (
	"net/http"
	"testing"
)

func TestRegisterDuplicateEmailReturns409(t *testing.T) {
	env := newTestEnv(t)
	env.register("dup@test.com", "Ada", "Lovelace", "public")

	req := multipartRequest("/api/auth/register", map[string]string{
		"email": "DUP@test.com", "password": "Password123!", // email is normalised to lower case
		"first_name": "Other", "last_name": "Person", "date_of_birth": "1999-05-05",
	}, "", "", nil)
	if rec := env.do(req, nil); rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
}

func TestRegisterValidationRules(t *testing.T) {
	env := newTestEnv(t)
	base := func() map[string]string {
		return map[string]string{
			"email": "v@test.com", "password": "Password123!",
			"first_name": "Ada", "last_name": "Lovelace", "date_of_birth": "2000-01-31",
		}
	}
	cases := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{"password too short", func(f map[string]string) { f["password"] = "short" }},
		{"invalid email", func(f map[string]string) { f["email"] = "not-an-email" }},
		{"bad date format", func(f map[string]string) { f["date_of_birth"] = "31/01/2000" }},
		{"unknown visibility", func(f map[string]string) { f["profile_visibility"] = "secret" }},
		{"missing first name", func(f map[string]string) { delete(f, "first_name") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fields := base()
			tc.mutate(fields)
			rec := env.do(multipartRequest("/api/auth/register", fields, "", "", nil), nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (%s)", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestLoginThenMeThenLogout(t *testing.T) {
	env := newTestEnv(t)
	env.register("flow@test.com", "Ada", "Lovelace", "public")

	login := env.postJSON("/api/auth/login", creds("flow@test.com", "Password123!"), nil)
	if login.Code != http.StatusOK {
		t.Fatalf("login status = %d", login.Code)
	}
	cookie := login.Result().Cookies()[0]

	if rec := env.get("/api/auth/me", cookie); rec.Code != http.StatusOK {
		t.Fatalf("/me with valid session: status = %d, want 200", rec.Code)
	}

	logout := env.postJSON("/api/auth/logout", nil, cookie)
	if logout.Code != http.StatusOK && logout.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d", logout.Code)
	}
	if rec := env.get("/api/auth/me", cookie); rec.Code != http.StatusUnauthorized {
		t.Fatalf("/me after logout: status = %d, want 401", rec.Code)
	}
}
