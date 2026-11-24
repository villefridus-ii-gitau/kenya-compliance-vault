package sdk_test

import (
	"fmt"
	"net/http"

	sdk "github.com/kenya-compliance-vault/kenya-compliance-vault/sdk/go"
	"github.com/kenya-compliance-vault/kenya-compliance-vault/verify"
)

// NewVerifierOptionsForTest helper keeps test setup compact.
func NewVerifierOptionsForTest(baseURL string, v *sdk.Vault) verify.Options {
	return verify.Options{
		BaseURL:  baseURL,
		Vault:    v,
		TenantID: "sdk-test",
	}
}

func ExampleNewVault() {
	v, err := sdk.NewVault(sdk.Config{AutoMigrate: true})
	if err != nil {
		panic(err)
	}
	defer v.Close()

	mux := http.NewServeMux()
	_, _ = sdk.Mount(mux, v, sdk.MountOptions{Prefix: "/compliance"})
	fmt.Println("mounted compliance vault:", v.Store != nil)
	// Output:
	// mounted compliance vault: true
}
