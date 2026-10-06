package app

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	dbsqlite "social-network/backend/pkg/db/sqlite"
)

// testEnv bundles an App backed by a throw-away SQLite database
// (created in a temp dir and migrated with the real .sql migrations).
type testEnv struct {
	t       *testing.T
	app     *App
	handler http.Handler
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()

	db, err := dbsqlite.Open(dbsqlite.Config{
		Path:           filepath.Join(dir, "test.db"),
		MigrationsPath: filepath.Join("..", "..", "pkg", "db", "migrations", "sqlite"),
	})
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	a, err := New(db, Config{UploadDir: filepath.Join(dir, "uploads")})
	if err != nil {
		t.Fatalf("init app: %v", err)
	}
	return &testEnv{t: t, app: a, handler: a.Routes()}
}

// do sends a request through the full handler chain (CORS, headers, mux).
func (e *testEnv) do(req *http.Request, cookie *http.Cookie) *httptest.ResponseRecorder {
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) postJSON(path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	return e.do(req, cookie)
}

func (e *testEnv) get(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
	return e.do(httptest.NewRequest(http.MethodGet, path, nil), cookie)
}

// multipartRequest builds a multipart/form-data request, optionally with a file part.
func multipartRequest(path string, fields map[string]string,
	fileField, fileName string, fileData []byte) *http.Request {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if fileField != "" {
		part, _ := mw.CreateFormFile(fileField, fileName)
		_, _ = part.Write(fileData)
	}
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

type testUser struct {
	ID     string
	Email  string
	Cookie *http.Cookie
}

// register creates an account through the real /api/auth/register endpoint.
func (e *testEnv) register(email, first, last, visibility string) testUser {
	e.t.Helper()
	req := multipartRequest("/api/auth/register", map[string]string{
		"email":              email,
		"password":           "Password123!",
		"first_name":         first,
		"last_name":          last,
		"date_of_birth":      "2000-01-31",
		"profile_visibility": visibility,
	}, "", "", nil)
	rec := e.do(req, nil)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("register %s: status %d body %s", email, rec.Code, rec.Body.String())
	}
	var out struct {
		User User `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)

	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			session = c
		}
	}
	if session == nil {
		e.t.Fatalf("register %s: no session cookie returned", email)
	}
	return testUser{ID: out.User.ID, Email: email, Cookie: session}
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

func newJSONRequest(method, path, raw string) *http.Request {
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(raw)))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// Small builders that keep the test bodies short and readable.
func creds(email, password string) map[string]string {
	return map[string]string{"email": email, "password": password}
}

func target(userID string) map[string]string { return map[string]string{"target_user_id": userID} }

func answer(requestID, action string) map[string]string {
	return map[string]string{"request_id": requestID, "action": action}
}

func profileURL(u testUser) string { return "/api/profile/view?user_id=" + u.ID }

// queryString runs a single-value SQL query against the test database.
func (e *testEnv) queryString(query string, args ...any) string {
	e.t.Helper()
	var out string
	if err := e.app.db.QueryRow(query, args...).Scan(&out); err != nil {
		e.t.Fatal(err)
	}
	return out
}
