package sql

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	_ "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql/drivers"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/values"
)

func TestNormalizeDialectAcceptsAliasesAndTypos(t *testing.T) {
	cases := map[string]Dialect{
		"postgres":     DialectPostgres,
		" PostgreSQL ": DialectPostgres,
		"postgresql":   DialectPostgres,
		"postgress":    DialectPostgres,
		"PG":           DialectPostgres,
		"mysql":        DialectMySQL,
		"MariaDB":      DialectMySQL,
		"sqlite":       DialectSQLite,
		"SQLite3":      DialectSQLite,
		"sqllite":      DialectSQLite,
		"SQL Server":   DialectSQLServer,
		"mssql":        DialectSQLServer,
		"OracleDB":     DialectOracle,
	}
	for input, want := range cases {
		got, err := NormalizeDialect(input)
		if err != nil || got != want {
			t.Errorf("NormalizeDialect(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
}

func TestNormalizeDialectRejectsUnknownProvider(t *testing.T) {
	_, err := NormalizeDialect("mongo_db")
	if err == nil {
		t.Fatal("expected an error for an unsupported provider")
	}
	if !errors.Is(err, values.ErrInvalid) {
		t.Fatalf("error should wrap values.ErrInvalid: %v", err)
	}
	if !strings.Contains(err.Error(), "postgres") {
		t.Fatalf("error should list supported providers: %v", err)
	}
}

func TestOpenWithMisspelledDialectUsesRealDriver(t *testing.T) {
	// An alias must reach the same SQLite driver as the canonical name.
	st, err := Open(Dialect("sqllite"), ":memory:", Options{})
	if err != nil {
		t.Fatalf("Open(sqllite) failed: %v", err)
	}
	defer st.Close()
	if st.opts.Dialect != DialectSQLite {
		t.Fatalf("dialect not normalized inside Store: %s", st.opts.Dialect)
	}
	if err := st.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate with normalized dialect failed: %v", err)
	}
}

func TestOpenRejectsEmptyDSN(t *testing.T) {
	if _, err := Open(DialectSQLite, "  ", Options{}); err == nil {
		t.Fatal("empty DSN must be rejected instead of opening a surprise temporary database")
	}
}

func TestNewFromStdDBNormalizesAndRejectsInvalidOptions(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := NewFromStdDB(db, Options{Dialect: Dialect("MariaDB"), TablePrefix: "kcv_"})
	if err != nil || st.opts.Dialect != DialectMySQL {
		t.Fatalf("expected MariaDB alias to normalize to mysql: %+v %v", st, err)
	}
	if _, err := NewFromStdDB(db, Options{Dialect: Dialect("bogusdb")}); err == nil {
		t.Fatal("expected invalid dialect error")
	}
	if _, err := Open(DialectSQLite, ":memory:", Options{TablePrefix: "bad;prefix"}); err == nil {
		t.Fatal("expected unsafe table prefix to be rejected")
	}
}
