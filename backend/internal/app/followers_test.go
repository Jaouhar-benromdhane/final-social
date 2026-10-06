package app

import (
	"net/http"
	"testing"
)

func TestCannotFollowYourself(t *testing.T) {
	env := newTestEnv(t)
	a := env.register("a@test.com", "Alice", "A", "public")

	rec := env.postJSON("/api/follows/request", target(a.ID), a.Cookie)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestFollowPublicProfileIsImmediate(t *testing.T) {
	env := newTestEnv(t)
	alice := env.register("alice@test.com", "Alice", "A", "public")
	bob := env.register("bob@test.com", "Bob", "B", "public")

	rec := env.postJSON("/api/follows/request", target(bob.ID), alice.Cookie)
	got := decode[map[string]any](t, rec)
	if rec.Code != http.StatusOK || got["status"] != "following" || got["auto_followed"] != true {
		t.Fatalf("public follow should be immediate, got %d %v", rec.Code, got)
	}
}

// Same scenario as the manual run of section 7.2:
// private profile → pending request → notification → accept.
func TestPrivateProfileFollowRequestLifecycle(t *testing.T) {
	env := newTestEnv(t)
	alice := env.register("alice@test.com", "Alice", "A", "public")
	bob := env.register("bob@test.com", "Bob", "B", "private")

	// 1. A private profile is hidden from a non-follower.
	if rec := env.get(profileURL(bob), alice.Cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("private profile before follow: status = %d, want 403", rec.Code)
	}

	// 2. Following a private profile creates a pending request, not a follow.
	rec := env.postJSON("/api/follows/request", target(bob.ID), alice.Cookie)
	req := decode[map[string]any](t, rec)
	if req["status"] != "pending" || req["auto_followed"] != false {
		t.Fatalf("expected pending request, got %v", req)
	}
	requestID, _ := req["request_id"].(string)

	// 3. The target receives a notification.
	notifs := decode[struct {
		Notifications []notificationItem `json:"notifications"`
		UnreadCount   int                `json:"unread_count"`
	}](t, env.get("/api/notifications", bob.Cookie))
	if notifs.UnreadCount != 1 || notifs.Notifications[0].Type != "follow_request" {
		t.Fatalf("expected 1 unread follow_request notification, got %+v", notifs)
	}

	// 4. Still hidden while the request is pending.
	if rec := env.get(profileURL(bob), alice.Cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("profile while pending: status = %d, want 403", rec.Code)
	}

	// 5. Bob accepts → Alice becomes a follower and can see the profile.
	rec = env.postJSON("/api/follows/requests/respond", answer(requestID, "accept"), bob.Cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("accept: status = %d body %s", rec.Code, rec.Body.String())
	}
	if rec := env.get(profileURL(bob), alice.Cookie); rec.Code != http.StatusOK {
		t.Fatalf("profile after accept: status = %d, want 200", rec.Code)
	}
	profile := decode[myProfileResponse](t, env.get(profileURL(bob), alice.Cookie))
	if profile.Stats.Followers != 1 {
		t.Errorf("followers = %d, want 1", profile.Stats.Followers)
	}
}

func TestOnlyTheTargetCanRespondToARequest(t *testing.T) {
	env := newTestEnv(t)
	alice := env.register("alice@test.com", "Alice", "A", "public")
	bob := env.register("bob@test.com", "Bob", "B", "private")
	mallory := env.register("mallory@test.com", "Mallory", "M", "public")

	req := decode[map[string]any](t, env.postJSON("/api/follows/request", target(bob.ID), alice.Cookie))
	requestID, _ := req["request_id"].(string)

	rec := env.postJSON("/api/follows/requests/respond", answer(requestID, "accept"), mallory.Cookie)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("third party responding: status = %d, want 404", rec.Code)
	}
}

func TestToggleProfileVisibility(t *testing.T) {
	env := newTestEnv(t)
	alice := env.register("alice@test.com", "Alice", "A", "public")
	bob := env.register("bob@test.com", "Bob", "B", "public")

	if rec := env.get(profileURL(bob), alice.Cookie); rec.Code != http.StatusOK {
		t.Fatalf("public profile: status = %d, want 200", rec.Code)
	}

	patch := func(v string) int {
		raw := `{"visibility":"` + v + `"}`
		req := newJSONRequest(http.MethodPatch, "/api/profile/me/visibility", raw)
		return env.do(req, bob.Cookie).Code
	}
	if code := patch("private"); code != http.StatusOK {
		t.Fatalf("switch to private: status = %d", code)
	}
	if rec := env.get(profileURL(bob), alice.Cookie); rec.Code != http.StatusForbidden {
		t.Fatalf("profile after switching to private: status = %d, want 403", rec.Code)
	}
	if code := patch("invalid"); code != http.StatusBadRequest {
		t.Fatalf("invalid visibility: status = %d, want 400", code)
	}
}
