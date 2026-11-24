// Package drivers registers pure-Go database/sql drivers for PostgreSQL
// ("postgres"), MySQL/MariaDB ("mysql"), and SQLite ("sqlite") so callers and
// the kenya-compliance-vault CLI can connect via store/sql.Open.
package drivers

import (
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)
