package app

import "testing"

// Verifies that the 6 real SQL migrations build the schema documented in the dossier:
// 19 business tables, foreign keys enforced, cascade deletes working.
func TestMigrationsCreateTheDocumentedSchema(t *testing.T) {
	env := newTestEnv(t)

	var tables int
	err := env.app.db.QueryRow(`
		SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table'
		  AND name NOT LIKE 'sqlite_%'
		  AND name != 'schema_migrations'`).Scan(&tables)
	if err != nil {
		t.Fatal(err)
	}
	if tables != 19 {
		t.Errorf("business tables = %d, want 19", tables)
	}

	var version int
	if err := env.app.db.QueryRow(`SELECT version FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 6 {
		t.Errorf("schema version = %d, want 6", version)
	}
}

func TestForeignKeysAreEnforced(t *testing.T) {
	env := newTestEnv(t)
	_, err := env.app.db.Exec(`
		INSERT INTO sessions (id, user_id, session_token, expires_at, created_at)
		VALUES ('s1', 'no-such-user', 'tok', '2099-01-01T00:00:00Z', CURRENT_TIMESTAMP)`)
	if err == nil {
		t.Fatal("inserting a session for an unknown user must fail (FOREIGN KEY)")
	}
}

func TestDeletingAUserCascadesToTheirSessions(t *testing.T) {
	env := newTestEnv(t)
	u := env.register("cascade@test.com", "Ada", "Lovelace", "public")

	if _, err := env.app.db.Exec(`DELETE FROM users WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = env.app.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE user_id = ?`, u.ID).Scan(&n)
	if n != 0 {
		t.Fatalf("%d orphan session(s) left after deleting the user (ON DELETE CASCADE expected)", n)
	}
}
