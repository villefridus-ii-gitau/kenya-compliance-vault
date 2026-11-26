// Package sdk provides the public Go SDK facade for Kenya Compliance Vault.
package sdk

import (
	"net/http"

	"github.com/kenya-compliance-vault/kenya-compliance-vault/api"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/esign"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/odpc"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/routes"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/storage"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/store"
	sqlstore "github.com/kenya-compliance-vault/kenya-compliance-vault/store/sql"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/vault"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/verify"
)

type Vault = vault.ComplianceVault
type Config = vault.Config
type UploadDocumentRequest = vault.UploadDocumentRequest
type MountOptions = api.MountOptions
type RouteSpec = routes.RouteSpec
type SQLDialect = sqlstore.Dialect
type VerifyReport = verify.VerificationReport

const (
	DialectPostgres  = sqlstore.DialectPostgres
	DialectMySQL     = sqlstore.DialectMySQL
	DialectSQLite    = sqlstore.DialectSQLite
	DialectSQLServer = sqlstore.DialectSQLServer
	DialectOracle    = sqlstore.DialectOracle
)

// NormalizeDialect accepts common alternative spellings of database providers
// and returns the canonical Dialect, or an error listing supported providers.
func NormalizeDialect(name string) (SQLDialect, error) { return sqlstore.NormalizeDialect(name) }

// NewVault initializes a Kenya Compliance Vault using shared DB, dedicated DB, SplitStore, or memory.
func NewVault(cfg Config) (*Vault, error) {
	return vault.New(cfg)
}

// Mount mounts all Kenya Compliance Vault endpoints onto a host *http.ServeMux.
func Mount(mux *http.ServeMux, v *Vault, opts MountOptions) (*api.Server, error) {
	return api.Mount(mux, v, opts)
}

// NewVerifier creates an end-to-end compliance verification runner.
func NewVerifier(opts verify.Options) *verify.Runner {
	return verify.NewRunner(opts)
}

// Re-exported error sentinels for caller convenience.
var (
	ErrGuardianConsentRequired    = odpc.ErrGuardianConsentRequired
	ErrCrossBorderTransferBlocked = odpc.ErrCrossBorderTransferBlocked
	ErrLegalHoldActive            = odpc.ErrLegalHoldActive
	ErrKICAExcludedDocument       = esign.ErrKICAExcludedDocument
	ErrOutOfOrderSigner           = esign.ErrOutOfOrderSigner
	ErrInvalidWebhookSignature    = esign.ErrInvalidWebhookSignature
	ErrWebhookNotConfigured       = esign.ErrWebhookNotConfigured
	ErrBlobNotFound               = storage.ErrBlobNotFound
	ErrBlobTampered               = storage.ErrBlobTampered
	ErrNotFound                   = store.ErrNotFound
)
