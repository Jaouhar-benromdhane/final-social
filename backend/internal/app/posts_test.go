package app

import (
	"net/http"
	"testing"
)

func (e *testEnv) createPost(u testUser, content, privacy, allowed string) *http.Request {
	fields := map[string]string{"content": content, "privacy": privacy}
	if allowed != "" {
		fields["allowed_user_ids"] = allowed
	}
	return multipartRequest("/api/posts", fields, "", "", nil)
}

func feedContents(t *testing.T, env *testEnv, viewer testUser) map[string]bool {
	t.Helper()
	feed := decode[map[string][]postItem](t, env.get("/api/posts/feed", viewer.Cookie))
	seen := map[string]bool{}
	for _, p := range feed["posts"] {
		seen[p.Content] = true
	}
	return seen
}

func TestPostRequiresAuthentication(t *testing.T) {
	env := newTestEnv(t)
	req := multipartRequest("/api/posts", map[string]string{"content": "hello"}, "", "", nil)
	if rec := env.do(req, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestPostPrivacyLevels(t *testing.T) {
	env := newTestEnv(t)
	author := env.register("author@test.com", "Author", "A", "public")
	follower := env.register("follower@test.com", "Follower", "F", "public")
	chosen := env.register("chosen@test.com", "Chosen", "C", "public")
	stranger := env.register("stranger@test.com", "Stranger", "S", "public")

	// follower and chosen follow the author (public profile → immediate follow)
	for _, u := range []testUser{follower, chosen} {
		env.postJSON("/api/follows/request", map[string]string{"target_user_id": author.ID}, u.Cookie)
	}

	for content, spec := range map[string][2]string{
		"public post":         {"public", ""},
		"followers-only post": {"almost_private", ""},
		"chosen-only post":    {"private", `["` + chosen.ID + `"]`},
	} {
		rec := env.do(env.createPost(author, content, spec[0], spec[1]), author.Cookie)
		if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
			t.Fatalf("create %q: status %d body %s", content, rec.Code, rec.Body.String())
		}
	}

	check := func(name string, viewer testUser, public, followers, chosenOnly bool) {
		seen := feedContents(t, env, viewer)
		got := [3]bool{seen["public post"], seen["followers-only post"], seen["chosen-only post"]}
		want := [3]bool{public, followers, chosenOnly}
		if got != want {
			t.Errorf("%s sees %v, want %v (public, followers-only, chosen-only)", name, got, want)
		}
	}
	check("author", author, true, true, true)
	check("follower", follower, true, true, false)
	check("chosen user", chosen, true, true, true)
	check("stranger", stranger, true, false, false)
}

func TestPrivatePostNeedsAtLeastOneFollower(t *testing.T) {
	env := newTestEnv(t)
	author := env.register("author@test.com", "Author", "A", "public")
	stranger := env.register("stranger@test.com", "Stranger", "S", "public")

	// stranger does not follow the author → silently filtered out → no allowed user left
	rec := env.do(env.createPost(author, "secret", "private", `["`+stranger.ID+`"]`), author.Cookie)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestPostWithInvalidPrivacyIsRejected(t *testing.T) {
	env := newTestEnv(t)
	author := env.register("author@test.com", "Author", "A", "public")
	rec := env.do(env.createPost(author, "x", "everyone", ""), author.Cookie)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}
