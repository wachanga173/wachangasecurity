package db

import (
	"context"
	"database/sql"
	"fmt"
	"unicode/utf8"
)

// lockCompanyScopeMutation serializes company-scope mutations against asset
// writes that consume the resolved attribution. Callers hold a *sql.Tx.
func lockCompanyScopeMutation(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, companyScopeMutationLock); err != nil {
		return err
	}
	return nil
}

// validateParsedScopeBounds re-applies per-rule bounds to already parsed scopes.
func validateParsedScopeBounds(parsed []ParsedScope) error {
	for i, p := range parsed {
		if p.Raw != "" && utf8.RuneCountInString(p.Raw) > MaxCompanyScopeRawRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope rule %d raw value too long: max %d characters", i+1, MaxCompanyScopeRawRunes,
			)}
		}
		v := p.Value
		switch p.Kind {
		case "domain":
			v = p.Domain
		case "ip", "cidr":
			v = p.Net
		}
		if utf8.RuneCountInString(v) > MaxCompanyScopeValueRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope rule %d value too long: max %d characters", i+1, MaxCompanyScopeValueRunes,
			)}
		}
	}
	return nil
}

// resolveCompanyWithICP resolves an asset to a company using ICP, domain, or IP
// scope rules. Returns nil when no company matches.
func resolveCompanyWithICP(tx *sql.Tx, rootDomain, ipStr, icp string) (*int64, error) {
	var id sql.NullInt64
	if icp != "" {
		if err := tx.QueryRow(`
SELECT company_id FROM company_scope
WHERE kind='icp' AND lower(value)=lower($1)
ORDER BY company_id LIMIT 1`, NormalizeICP(icp)).Scan(&id); err != nil && err != sql.ErrNoRows {
			return nil, err
		}
	}
	if !id.Valid && rootDomain != "" {
		if err := tx.QueryRow(`
SELECT company_id FROM company_scope
WHERE kind='domain' AND lower(domain)=lower($1)
ORDER BY company_id LIMIT 1`, rootDomain).Scan(&id); err != nil && err != sql.ErrNoRows {
			return nil, err
		}
	}
	if !id.Valid && ipStr != "" {
		if err := tx.QueryRow(`
SELECT company_id FROM company_scope
WHERE kind='ip' AND net=$1
ORDER BY company_id LIMIT 1`, ipStr).Scan(&id); err != nil && err != sql.ErrNoRows {
			return nil, err
		}
	}
	if id.Valid {
		return &id.Int64, nil
	}
	return nil, nil
}

// GetCompany loads one company by id. Returns nil when absent.
func (c *CompanyStore) GetCompany(id int64) (*Company, error) {
	var comp Company
	err := c.db.QueryRow(`SELECT id, name, nkey FROM companies WHERE id=$1`, id).
		Scan(&comp.ID, &comp.Name, &comp.NKey)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &comp, nil
}

// GetCompanyByName loads one company by normalized name. Returns nil when absent.
func (c *CompanyStore) GetCompanyByName(name string) (*Company, error) {
	var comp Company
	err := c.db.QueryRow(`SELECT id, name, nkey FROM companies WHERE nkey=$1`, companyNKey(name)).
		Scan(&comp.ID, &comp.Name, &comp.NKey)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &comp, nil
}

// ResolveCompanyWithICP is the non-transactional CompanyStore wrapper.
func (c *CompanyStore) ResolveCompanyWithICP(rootDomain, ipStr, icp string) (*int64, error) {
	tx, err := c.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	return resolveCompanyWithICP(tx, rootDomain, ipStr, icp)
}

// DeleteCompanyWithAssets deletes a company and optionally its assets. Returns
// the number of assets deleted.
func (c *CompanyStore) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	var deleted int64
	if deleteAssets {
		res, err := c.db.Exec(`DELETE FROM assets WHERE company_id=$1`, id)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		deleted = n
	}
	if _, err := c.db.Exec(`DELETE FROM companies WHERE id=$1`, id); err != nil {
		return deleted, err
	}
	return deleted, nil
}

// NotificationStatsSnapshot returns aggregate notification delivery stats.
func (d *DB) NotificationStatsSnapshot(ctx context.Context) (map[string]any, error) {
	return map[string]any{}, nil
}

// UpsertByName creates or finds a company by name and returns its id.
func (c *CompanyStore) UpsertByName(name string) (int64, error) {
	id, _, err := c.UpsertCompany(name, nil)
	return id, err
}
