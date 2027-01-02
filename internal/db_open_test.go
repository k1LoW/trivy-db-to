package internal

import (
	"testing"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

func TestDBOpen(t *testing.T) {
	tests := []struct {
		dsn        string
		wantDriver string
	}{
		{"mysql://root:mypass@127.0.0.1:33357/trivydb", "mysql"},
		{"pg://postgres:pgpass@127.0.0.1:35432/trivydb?sslmode=disable", "postgres"},
		{"postgres://postgres:pgpass@127.0.0.1:35432/trivydb?sslmode=disable", "postgres"},
		{"pq://postgres:pgpass@127.0.0.1:35432/trivydb?sslmode=disable", "postgres"},
		{"sqlite://./trivydb.sqlite3", "sqlite"},
	}
	for _, tt := range tests {
		db, got, err := dbOpen(tt.dsn)
		if err != nil {
			t.Errorf("dbOpen(%s) error = %v", tt.dsn, err)
			continue
		}
		if err := db.Close(); err != nil {
			t.Error(err)
		}
		if got != tt.wantDriver {
			t.Errorf("dbOpen(%s) driver = %s, want %s", tt.dsn, got, tt.wantDriver)
		}
	}
}
