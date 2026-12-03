// Command migrationguard scans migration files for destructive SQL that has
// not been explicitly reviewed. It exits non-zero when a finding is present.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/villefridus-ii-gitau/kenya-compliance-vault/internal/migrationguard"
)

func main() {
	roots := os.Args[1:]
	if len(roots) == 0 {
		roots = []string{"migrations", "store/sql"}
	}
	var findings []migrationguard.Finding
	for _, root := range roots {
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".sql") {
				return nil
			}
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			defer file.Close()
			found, err := migrationguard.Check(file, path)
			if err != nil {
				return err
			}
			findings = append(findings, found...)
			return nil
		})
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "migrationguard:", err)
			os.Exit(2)
		}
	}
	if len(findings) > 0 {
		for _, finding := range findings {
			fmt.Fprintln(os.Stderr, finding)
		}
		fmt.Fprintln(os.Stderr, "Destructive migration statements must carry '-- safe: <reason>'.")
		os.Exit(1)
	}
	fmt.Println("migrationguard: no unreviewed destructive statements")
}
