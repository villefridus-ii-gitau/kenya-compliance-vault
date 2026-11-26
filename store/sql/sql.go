// Package sql implements store.Store over relational SQL databases including
// PostgreSQL, MySQL/MariaDB, SQLite, SQL Server, and Oracle.
//
// It supports both:
//   - Shared application database mode via NewFromStdDB(hostDB, opts) using a
//     configurable TablePrefix (default "kcv_") or SchemaName so compliance tables
//     coexist cleanly alongside host app tables without altering or closing hostDB.
//   - Separate dedicated compliance database mode via Open(dialect, dsn, opts).
package sql

import (
	"context"
	stdsql "database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/values"
)

// Dialect selects SQL quoting, placeholder, and DDL conventions.
type Dialect string

const (
	DialectPostgres  Dialect = "postgres"
	DialectMySQL     Dialect = "mysql"
	DialectSQLite    Dialect = "sqlite"
	DialectSQLServer Dialect = "sqlserver"
	DialectOracle    Dialect = "oracle"
)

// dialectAliases maps common alternative names and frequent misspellings of
// database providers to the canonical dialect. It lets a config file say
// "PostgreSQL" or "sqllite" without silently falling back to a different DB.
var dialectAliases = map[string]string{
	"postgresql":  string(DialectPostgres),
	"pg":          string(DialectPostgres),
	"psql":        string(DialectPostgres),
	"postgress":   string(DialectPostgres),
	"post_gres":   string(DialectPostgres),
	"postres":     string(DialectPostgres),
	"postgresq":   string(DialectPostgres),
	"maria":       string(DialectMySQL),
	"mariadb":     string(DialectMySQL),
	"my_sql":      string(DialectMySQL),
	"sqlite3":     string(DialectSQLite),
	"sqllite":     string(DialectSQLite),
	"sql_lite":    string(DialectSQLite),
	"mssql":       string(DialectSQLServer),
	"ms_sql":      string(DialectSQLServer),
	"sql_server":  string(DialectSQLServer),
	"sqlserverdb": string(DialectSQLServer),
	"ora":         string(DialectOracle),
	"oracledb":    string(DialectOracle),
	"oracle_db":   string(DialectOracle),
	"postgres_db": string(DialectPostgres),
	"mysql_db":    string(DialectMySQL),
	"sqlite_db":   string(DialectSQLite),
}

// SupportedDialects lists the canonical dialect names accepted by this package.
func SupportedDialects() []Dialect {
	return []Dialect{DialectPostgres, DialectMySQL, DialectSQLite, DialectSQLServer, DialectOracle}
}

// NormalizeDialect resolves a user-supplied database provider name (including
// common aliases and misspellings) to a canonical Dialect. Unknown values are
// rejected with an error that lists the supported providers and suggests the
// closest one, instead of silently choosing a different backend.
func NormalizeDialect(name string) (Dialect, error) {
	allowed := make([]string, 0, len(dialectAliases)+5)
	for _, d := range SupportedDialects() {
		allowed = append(allowed, string(d))
	}
	// Include aliases as candidates so a typo of an alias ("mariadbh") suggests
	// the alias that resolves correctly.
	for alias := range dialectAliases {
		allowed = append(allowed, alias)
	}
	sort.Strings(allowed)
	resolved, err := values.OneOfAliases("SQL dialect", name, dialectAliases, allowed...)
	if err != nil {
		// Report only canonical dialects in the error; aliases are accepted but
		// are not the documented choices.
		if inv, ok := err.(*values.InvalidError); ok {
			inv.Allowed = make([]string, 0, len(SupportedDialects()))
			for _, d := range SupportedDialects() {
				inv.Allowed = append(inv.Allowed, string(d))
			}
		}
		return "", err
	}
	return Dialect(resolved), nil
}

// Options configures SQL store dialect, table prefix, and optional schema isolation.
type Options struct {
	Dialect     Dialect
	TablePrefix string // Defaults to "kcv_" to avoid collisions in shared app DBs
	SchemaName  string // Optional SQL schema (e.g. "compliance" on PostgreSQL)
}

// Store implements store.Store over a standard *database/sql.DB.
type Store struct {
	db     *stdsql.DB
	opts   Options
	ownsDB bool
}

var safeIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func normalizeOptions(opts Options) (Options, error) {
	if opts.Dialect == "" {
		opts.Dialect = DialectPostgres
	} else {
		normalized, err := NormalizeDialect(string(opts.Dialect))
		if err != nil {
			return opts, err
		}
		opts.Dialect = normalized
	}
	if opts.TablePrefix == "" {
		opts.TablePrefix = "kcv_"
	}
	if !safeIdent.MatchString(opts.TablePrefix) {
		return opts, fmt.Errorf("invalid table prefix %q", opts.TablePrefix)
	}
	if opts.SchemaName != "" && !safeIdent.MatchString(opts.SchemaName) {
		return opts, fmt.Errorf("invalid schema name %q", opts.SchemaName)
	}
	return opts, nil
}

// NewFromStdDB wraps an existing host application *sql.DB (shared DB mode).
// Calling Close() on the resulting Store does not close the caller's *sql.DB.
func NewFromStdDB(db *stdsql.DB, opts Options) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("nil *sql.DB")
	}
	cleanOpts, err := normalizeOptions(opts)
	if err != nil {
		return nil, err
	}
	return &Store{db: db, opts: cleanOpts, ownsDB: false}, nil
}

// Open opens a dedicated compliance database connection and pings it.
// Ensure the appropriate driver is registered (e.g. blank-import store/sql/drivers).
func Open(dialect Dialect, dsn string, opts Options) (*Store, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("dsn is required for a dedicated SQL store (use \":memory:\" for an ephemeral SQLite database)")
	}
	opts.Dialect = dialect
	cleanOpts, err := normalizeOptions(opts)
	if err != nil {
		return nil, err
	}
	var driver string
	// Use the normalized dialect so aliases and misspellings select the real
	// driver instead of failing type switches further down the line.
	switch cleanOpts.Dialect {
	case DialectPostgres:
		driver = "postgres"
	case DialectMySQL:
		driver = "mysql"
	case DialectSQLite:
		driver = "sqlite"
	default:
		return nil, fmt.Errorf("direct Open not built-in for %q; pass *sql.DB to NewFromStdDB", cleanOpts.Dialect)
	}
	db, err := stdsql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("opening %s db: %w", cleanOpts.Dialect, err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connecting to %s db: %w", cleanOpts.Dialect, err)
	}
	return &Store{db: db, opts: cleanOpts, ownsDB: true}, nil
}

// DB exposes the underlying *sql.DB (useful when running inspection queries).
func (s *Store) DB() *stdsql.DB { return s.db }

func (s *Store) DriverInfo() string {
	return fmt.Sprintf("sql:%s(prefix=%s,shared=%v)", s.opts.Dialect, s.opts.TablePrefix, !s.ownsDB)
}

func (s *Store) Close() error {
	if s.ownsDB && s.db != nil {
		return s.db.Close()
	}
	return nil
}

func (s *Store) quoteIdent(id string) string {
	switch s.opts.Dialect {
	case DialectMySQL:
		return "`" + id + "`"
	case DialectSQLServer:
		return "[" + id + "]"
	default:
		return `"` + id + `"`
	}
}

func (s *Store) table(base string) string {
	name := s.opts.TablePrefix + base
	if s.opts.SchemaName != "" && s.opts.Dialect != DialectSQLite {
		return s.quoteIdent(s.opts.SchemaName) + "." + s.quoteIdent(name)
	}
	return s.quoteIdent(name)
}

func (s *Store) ph(idx int) string {
	switch s.opts.Dialect {
	case DialectPostgres:
		return fmt.Sprintf("$%d", idx)
	case DialectSQLServer:
		return fmt.Sprintf("@p%d", idx)
	case DialectOracle:
		return fmt.Sprintf(":%d", idx)
	default:
		return "?"
	}
}

func (s *Store) textType(maxLen int) string {
	if s.opts.Dialect == DialectMySQL {
		return fmt.Sprintf("VARCHAR(%d)", maxLen)
	}
	return "TEXT"
}

func (s *Store) bodyType() string {
	if s.opts.Dialect == DialectMySQL {
		return "LONGTEXT"
	}
	return "TEXT"
}

// Migrate creates all prefixed compliance vault tables if they do not exist.
func (s *Store) Migrate(ctx context.Context) error {
	if s.opts.SchemaName != "" && s.opts.Dialect == DialectPostgres {
		if _, err := s.db.ExecContext(ctx, "CREATE SCHEMA IF NOT EXISTS "+s.quoteIdent(s.opts.SchemaName)); err != nil {
			return fmt.Errorf("creating schema %q: %w", s.opts.SchemaName, err)
		}
	}

	idCol := s.textType(128) + " PRIMARY KEY"
	strCol := s.textType(128)
	bodyCol := s.bodyType()

	ddls := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, owner_id %s, category %s, payload %s NOT NULL)`,
			s.table("documents"), idCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, external_id %s, status %s, payload %s NOT NULL)`,
			s.table("envelopes"), idCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, subject_id %s, purpose %s, status %s, payload %s NOT NULL)`,
			s.table("consents"), idCol, strCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, subject_id %s, status %s, payload %s NOT NULL)`,
			s.table("dsar_requests"), idCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, status %s, payload %s NOT NULL)`,
			s.table("breaches"), idCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, payload %s NOT NULL)`,
			s.table("transfers"), idCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, category %s, payload %s NOT NULL)`,
			s.table("retention_policies"), idCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, tenant_id %s, entity_id %s, status %s, payload %s NOT NULL)`,
			s.table("licenses"), idCol, strCol, strCol, strCol, bodyCol),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id %s, seq BIGINT NOT NULL, tenant_id %s, payload %s NOT NULL)`,
			s.table("audit_log"), idCol, strCol, bodyCol),
	}

	for _, ddl := range ddls {
		if _, err := s.db.ExecContext(ctx, ddl); err != nil {
			return fmt.Errorf("migrating compliance table: %w (ddl=%s)", err, ddl)
		}
	}
	return nil
}

// DiscoverTables lists tables visible in the connected database (used to verify
// shared DB coexistence or dedicated compliance DB isolation).
func (s *Store) DiscoverTables(ctx context.Context) ([]string, error) {
	var query string
	var args []any
	switch s.opts.Dialect {
	case DialectSQLite:
		query = "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
	default:
		query = "SELECT table_name FROM information_schema.tables"
		if s.opts.SchemaName != "" {
			query += " WHERE table_schema = " + s.ph(1)
			args = append(args, s.opts.SchemaName)
		}
		query += " ORDER BY table_name"
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

func (s *Store) upsert(ctx context.Context, tableName string, cols []string, vals []any) error {
	quotedCols := make([]string, len(cols))
	placeholders := make([]string, len(cols))
	updates := make([]string, 0, len(cols)-1)
	for i, c := range cols {
		qc := s.quoteIdent(c)
		quotedCols[i] = qc
		placeholders[i] = s.ph(i + 1)
		if c != "id" {
			switch s.opts.Dialect {
			case DialectMySQL:
				updates = append(updates, fmt.Sprintf("%s = VALUES(%s)", qc, qc))
			default:
				updates = append(updates, fmt.Sprintf("%s = EXCLUDED.%s", qc, qc))
			}
		}
	}

	switch s.opts.Dialect {
	case DialectPostgres, DialectSQLite:
		q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (id) DO UPDATE SET %s",
			s.table(tableName), strings.Join(quotedCols, ", "), strings.Join(placeholders, ", "), strings.Join(updates, ", "))
		_, err := s.db.ExecContext(ctx, q, vals...)
		return err
	case DialectMySQL:
		q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) ON DUPLICATE KEY UPDATE %s",
			s.table(tableName), strings.Join(quotedCols, ", "), strings.Join(placeholders, ", "), strings.Join(updates, ", "))
		_, err := s.db.ExecContext(ctx, q, vals...)
		return err
	default:
		// Portable fallback: UPDATE then INSERT
		setClauses := make([]string, 0, len(cols)-1)
		updArgs := make([]any, 0, len(vals))
		idx := 1
		for i, c := range cols {
			if c == "id" {
				continue
			}
			setClauses = append(setClauses, fmt.Sprintf("%s = %s", s.quoteIdent(c), s.ph(idx)))
			updArgs = append(updArgs, vals[i])
			idx++
		}
		updArgs = append(updArgs, vals[0])
		updQ := fmt.Sprintf("UPDATE %s SET %s WHERE id = %s", s.table(tableName), strings.Join(setClauses, ", "), s.ph(idx))
		res, err := s.db.ExecContext(ctx, updQ, updArgs...)
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				return nil
			}
		}
		insQ := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", s.table(tableName), strings.Join(quotedCols, ", "), strings.Join(placeholders, ", "))
		_, err = s.db.ExecContext(ctx, insQ, vals...)
		return err
	}
}

func getByID[T any](ctx context.Context, s *Store, tableName, tenantID, id string) (*T, error) {
	q := fmt.Sprintf("SELECT payload FROM %s WHERE id = %s", s.table(tableName), s.ph(1))
	args := []any{id}
	if tenantID != "" {
		q += " AND tenant_id = " + s.ph(2)
		args = append(args, tenantID)
	}
	var raw string
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&raw)
	if errors.Is(err, stdsql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func listByWhere[T any](ctx context.Context, s *Store, tableName string, conds []string, args []any, orderBy string, f store.Filter) ([]*T, error) {
	q := "SELECT payload FROM " + s.table(tableName)
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	if orderBy != "" {
		q += " ORDER BY " + orderBy
	}
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	if f.Offset > 0 {
		q += fmt.Sprintf(" OFFSET %d", f.Offset)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*T
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var item T
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			return nil, err
		}
		out = append(out, &item)
	}
	return out, rows.Err()
}

func (s *Store) SaveDocument(ctx context.Context, doc *store.Document) error {
	b, _ := json.Marshal(doc)
	return s.upsert(ctx, "documents", []string{"id", "tenant_id", "owner_id", "category", "payload"},
		[]any{doc.ID, doc.TenantID, doc.OwnerID, doc.Category, string(b)})
}
func (s *Store) GetDocument(ctx context.Context, tenantID, id string) (*store.Document, error) {
	return getByID[store.Document](ctx, s, "documents", tenantID, id)
}
func (s *Store) ListDocuments(ctx context.Context, f store.Filter) ([]*store.Document, error) {
	var conds []string
	var args []any
	addCond := func(col, val string) {
		if val != "" {
			args = append(args, val)
			conds = append(conds, col+" = "+s.ph(len(args)))
		}
	}
	addCond("tenant_id", f.TenantID)
	addCond("category", f.Category)
	addCond("owner_id", f.SubjectID)
	return listByWhere[store.Document](ctx, s, "documents", conds, args, "id ASC", f)
}

func (s *Store) SaveEnvelope(ctx context.Context, env *store.Envelope) error {
	b, _ := json.Marshal(env)
	return s.upsert(ctx, "envelopes", []string{"id", "tenant_id", "external_id", "status", "payload"},
		[]any{env.ID, env.TenantID, env.ExternalID, string(env.Status), string(b)})
}
func (s *Store) GetEnvelope(ctx context.Context, tenantID, id string) (*store.Envelope, error) {
	return getByID[store.Envelope](ctx, s, "envelopes", tenantID, id)
}
func (s *Store) GetEnvelopeByExternalID(ctx context.Context, externalID string) (*store.Envelope, error) {
	q := fmt.Sprintf("SELECT payload FROM %s WHERE external_id = %s", s.table("envelopes"), s.ph(1))
	var raw string
	err := s.db.QueryRowContext(ctx, q, externalID).Scan(&raw)
	if errors.Is(err, stdsql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var out store.Envelope
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return &out, nil
}
func (s *Store) ListEnvelopes(ctx context.Context, f store.Filter) ([]*store.Envelope, error) {
	var conds []string
	var args []any
	if f.TenantID != "" {
		args = append(args, f.TenantID)
		conds = append(conds, "tenant_id = "+s.ph(len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		conds = append(conds, "status = "+s.ph(len(args)))
	}
	return listByWhere[store.Envelope](ctx, s, "envelopes", conds, args, "id ASC", f)
}

func (s *Store) SaveConsent(ctx context.Context, rec *store.ConsentRecord) error {
	b, _ := json.Marshal(rec)
	return s.upsert(ctx, "consents", []string{"id", "tenant_id", "subject_id", "purpose", "status", "payload"},
		[]any{rec.ID, rec.TenantID, rec.SubjectID, rec.Purpose, string(rec.Status), string(b)})
}
func (s *Store) GetConsent(ctx context.Context, tenantID, id string) (*store.ConsentRecord, error) {
	return getByID[store.ConsentRecord](ctx, s, "consents", tenantID, id)
}
func (s *Store) ListConsents(ctx context.Context, f store.Filter) ([]*store.ConsentRecord, error) {
	var conds []string
	var args []any
	for _, pair := range [][2]string{{"tenant_id", f.TenantID}, {"subject_id", f.SubjectID}, {"purpose", f.Purpose}, {"status", f.Status}} {
		if pair[1] != "" {
			args = append(args, pair[1])
			conds = append(conds, pair[0]+" = "+s.ph(len(args)))
		}
	}
	return listByWhere[store.ConsentRecord](ctx, s, "consents", conds, args, "id ASC", f)
}

func (s *Store) SaveDSAR(ctx context.Context, req *store.DSARRequest) error {
	b, _ := json.Marshal(req)
	return s.upsert(ctx, "dsar_requests", []string{"id", "tenant_id", "subject_id", "status", "payload"},
		[]any{req.ID, req.TenantID, req.SubjectID, string(req.Status), string(b)})
}
func (s *Store) GetDSAR(ctx context.Context, tenantID, id string) (*store.DSARRequest, error) {
	return getByID[store.DSARRequest](ctx, s, "dsar_requests", tenantID, id)
}
func (s *Store) ListDSARs(ctx context.Context, f store.Filter) ([]*store.DSARRequest, error) {
	var conds []string
	var args []any
	for _, pair := range [][2]string{{"tenant_id", f.TenantID}, {"subject_id", f.SubjectID}, {"status", f.Status}} {
		if pair[1] != "" {
			args = append(args, pair[1])
			conds = append(conds, pair[0]+" = "+s.ph(len(args)))
		}
	}
	return listByWhere[store.DSARRequest](ctx, s, "dsar_requests", conds, args, "id ASC", f)
}

func (s *Store) SaveBreach(ctx context.Context, inc *store.BreachIncident) error {
	b, _ := json.Marshal(inc)
	return s.upsert(ctx, "breaches", []string{"id", "tenant_id", "status", "payload"},
		[]any{inc.ID, inc.TenantID, inc.Status, string(b)})
}
func (s *Store) GetBreach(ctx context.Context, tenantID, id string) (*store.BreachIncident, error) {
	return getByID[store.BreachIncident](ctx, s, "breaches", tenantID, id)
}
func (s *Store) ListBreaches(ctx context.Context, f store.Filter) ([]*store.BreachIncident, error) {
	var conds []string
	var args []any
	if f.TenantID != "" {
		args = append(args, f.TenantID)
		conds = append(conds, "tenant_id = "+s.ph(len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		conds = append(conds, "status = "+s.ph(len(args)))
	}
	return listByWhere[store.BreachIncident](ctx, s, "breaches", conds, args, "id ASC", f)
}

func (s *Store) SaveTransfer(ctx context.Context, tr *store.CrossBorderTransfer) error {
	b, _ := json.Marshal(tr)
	return s.upsert(ctx, "transfers", []string{"id", "tenant_id", "payload"},
		[]any{tr.ID, tr.TenantID, string(b)})
}
func (s *Store) ListTransfers(ctx context.Context, f store.Filter) ([]*store.CrossBorderTransfer, error) {
	var conds []string
	var args []any
	if f.TenantID != "" {
		args = append(args, f.TenantID)
		conds = append(conds, "tenant_id = "+s.ph(len(args)))
	}
	return listByWhere[store.CrossBorderTransfer](ctx, s, "transfers", conds, args, "id ASC", f)
}

func (s *Store) SaveRetentionPolicy(ctx context.Context, pol *store.RetentionPolicy) error {
	b, _ := json.Marshal(pol)
	return s.upsert(ctx, "retention_policies", []string{"id", "tenant_id", "category", "payload"},
		[]any{pol.ID, pol.TenantID, pol.Category, string(b)})
}
func (s *Store) GetRetentionPolicy(ctx context.Context, tenantID, id string) (*store.RetentionPolicy, error) {
	return getByID[store.RetentionPolicy](ctx, s, "retention_policies", tenantID, id)
}
func (s *Store) ListRetentionPolicies(ctx context.Context, f store.Filter) ([]*store.RetentionPolicy, error) {
	var conds []string
	var args []any
	if f.TenantID != "" {
		args = append(args, f.TenantID)
		conds = append(conds, "tenant_id = "+s.ph(len(args)))
	}
	if f.Category != "" {
		args = append(args, f.Category)
		conds = append(conds, "category = "+s.ph(len(args)))
	}
	return listByWhere[store.RetentionPolicy](ctx, s, "retention_policies", conds, args, "id ASC", f)
}

func (s *Store) SaveLicense(ctx context.Context, lic *store.ComplianceLicense) error {
	b, _ := json.Marshal(lic)
	return s.upsert(ctx, "licenses", []string{"id", "tenant_id", "entity_id", "status", "payload"},
		[]any{lic.ID, lic.TenantID, lic.EntityID, lic.Status, string(b)})
}
func (s *Store) ListLicenses(ctx context.Context, f store.Filter) ([]*store.ComplianceLicense, error) {
	var conds []string
	var args []any
	for _, pair := range [][2]string{{"tenant_id", f.TenantID}, {"entity_id", f.EntityID}, {"status", f.Status}} {
		if pair[1] != "" {
			args = append(args, pair[1])
			conds = append(conds, pair[0]+" = "+s.ph(len(args)))
		}
	}
	return listByWhere[store.ComplianceLicense](ctx, s, "licenses", conds, args, "id ASC", f)
}

func (s *Store) AppendAudit(ctx context.Context, entry *store.AuditEntry) error {
	b, _ := json.Marshal(entry)
	q := fmt.Sprintf("INSERT INTO %s (id, seq, tenant_id, payload) VALUES (%s, %s, %s, %s)",
		s.table("audit_log"), s.ph(1), s.ph(2), s.ph(3), s.ph(4))
	_, err := s.db.ExecContext(ctx, q, entry.ID, entry.Sequence, entry.TenantID, string(b))
	return err
}

func (s *Store) GetLatestAudit(ctx context.Context, tenantID string) (*store.AuditEntry, error) {
	q := fmt.Sprintf("SELECT payload FROM %s", s.table("audit_log"))
	var args []any
	if tenantID != "" {
		q += " WHERE tenant_id = " + s.ph(1)
		args = append(args, tenantID)
	}
	q += " ORDER BY seq DESC LIMIT 1"
	var raw string
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&raw)
	if errors.Is(err, stdsql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var out store.AuditEntry
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListAudit(ctx context.Context, f store.Filter) ([]*store.AuditEntry, error) {
	var conds []string
	var args []any
	if f.TenantID != "" {
		args = append(args, f.TenantID)
		conds = append(conds, "tenant_id = "+s.ph(len(args)))
	}
	return listByWhere[store.AuditEntry](ctx, s, "audit_log", conds, args, "seq ASC", f)
}
