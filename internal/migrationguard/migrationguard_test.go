package migrationguard

import (
	"strings"
	"testing"
)

func TestCheckFlagsDestructiveStatements(t *testing.T) {
	cases := []string{
		"DROP TABLE kcv_audit_log;",
		"drop column payload from kcv_documents;",
		"TRUNCATE TABLE kcv_consents;",
		"DELETE FROM kcv_breaches WHERE tenant_id = 'x';",
		"ALTER TABLE kcv_documents DROP COLUMN owner_id;",
	}
	for _, statement := range cases {
		findings, err := Check(strings.NewReader("-- migration\n"+statement+"\n"), "test.sql")
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		if len(findings) != 1 || findings[0].Line != 2 {
			t.Fatalf("%q: findings=%+v", statement, findings)
		}
	}
}

func TestCheckAllowsReviewedStatements(t *testing.T) {
	sql := "-- migration\nDROP TABLE old_table; -- safe: temporary table created in this migration\n"
	findings, err := Check(strings.NewReader(sql), "test.sql")
	if err != nil || len(findings) != 0 {
		t.Fatalf("reviewed statement should pass: %+v err=%v", findings, err)
	}
}

func TestCheckAllowsAdditiveMigrationsAndComments(t *testing.T) {
	sql := `-- additive schema change
CREATE TABLE kcv_outbox (id TEXT PRIMARY KEY);
ALTER TABLE kcv_documents ADD COLUMN classification TEXT;
-- DROP TABLE legacy_table;  (not executed)
`
	findings, err := Check(strings.NewReader(sql), "test.sql")
	if err != nil || len(findings) != 0 {
		t.Fatalf("additive migration should pass: %+v err=%v", findings, err)
	}
}

func TestCheckReportsMultipleFindings(t *testing.T) {
	sql := "DROP TABLE a;\nCREATE TABLE a (id INT);\nTRUNCATE TABLE b;\n"
	findings, err := Check(strings.NewReader(sql), "test.sql")
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	if findings[0].Line != 1 || findings[1].Line != 3 {
		t.Fatalf("line numbers wrong: %+v", findings)
	}
}

func TestFindingString(t *testing.T) {
	f := Finding{File: "m/1.sql", Line: 7, SQL: "DROP TABLE", Reason: "review"}
	if !strings.Contains(f.String(), "m/1.sql:7") {
		t.Fatalf("unexpected finding text: %s", &f)
	}
}
