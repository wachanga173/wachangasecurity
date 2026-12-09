package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// =====================================================================
// Company entity layer
// =====================================================================

// Company is a row in the companies table.
type Company struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	NKey      string  `json:"nkey"`
	Logo      *string `json:"logo,omitempty"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

// CompanyWithScope extends Company with its scope rules and asset count.
type CompanyWithScope struct {
	Company
	Scope      []ScopeRule `json:"scope"`
	AssetCount int         `json:"asset_count"`
}

// ScopeRule is one company_scope row.
type ScopeRule struct {
	ID        int64  `json:"id"`
	CompanyID int64  `json:"company_id"`
	Kind      string `json:"kind"`
	Domain    string `json:"domain,omitempty"`
	Net       string `json:"net,omitempty"`
	Value     string `json:"value,omitempty"`
	Raw       string `json:"raw"`
	Reason    string `json:"reason,omitempty"`
}

// CompanyStore operates on the companies + company_scope tables.
type CompanyStore struct{ db *DB }

var (
	ErrCompanyNameConflict = errors.New("company name already exists")
	ErrCompanyNotFound     = errors.New("company not found")
)

const (
	// Enterprise scope does not limit the number of rules: entering ranges one IP /
	// domain at a time easily reaches thousands of entries; capping only forces users
	// to split into multiple enterprises. Request body size (server side
	// maxCompanyMutationBodyBytes) still serves as a backstop.
	//
	// Raw and normalized textual scope payloads are bounded by Unicode rune
	// count so multi-byte input is treated consistently by the API and DB layer.
	MaxCompanyScopeRawRunes   = 1024
	MaxCompanyScopeValueRunes = 1024
)

// CompanyScopeValidationError identifies a client-correctable scope error.
// Storage and transaction failures are returned as ordinary errors instead.
type CompanyScopeValidationError struct{ Message string }

func (e *CompanyScopeValidationError) Error() string { return e.Message }

// ValidateCompanyScopeInputBounds applies request-wide limits before parsing.
// Store methods call it again so non-HTTP callers cannot bypass the limits.
// Only constrains individual rule length, not rule count.
func ValidateCompanyScopeInputBounds(inputs []ScopeInput) error {
	for i, input := range inputs {
		if utf8.RuneCountInString(input.Value) > MaxCompanyScopeRawRunes {
			return &CompanyScopeValidationError{Message: fmt.Sprintf(
				"company scope rule %d raw value too long: max %d characters", i+1, MaxCompanyScopeRawRunes,
			)}
		}
	}
	return nil
}

// Scope writes rebuild derived asset ownership globally, so serialize them to
// ensure the committed attribution always reflects the latest committed rules.
// This key is reserved for company mutations; 7337741001 is the schema lock and
// 7337741002 is the cross-package test-suite lock.
const companyScopeMutationLock int64 = 7337741003

// Companies returns the company store.
func (d *DB) Companies() *CompanyStore { return &CompanyStore{db: d} }

// companyNKey normalises a company name: lowercase + trim + collapse whitespace.
func companyNKey(name string) string {
	return strings.Join(strings.Fields(strings.ToLower(name)), " ")
}

// UpsertCompany creates or updates a company by name. Returns the company id,
// whether a new row was inserted, and any error.
func (c *CompanyStore) UpsertCompany(name string, logo *string) (int64, bool, error) {
	nkey := companyNKey(name)
	if nkey == "" {
		return 0, false, fmt.Errorf("company name cannot be empty")
	}
	existing, err := c.GetCompanyByName(name)
	if err != nil {
		return 0, false, err
	}
	if existing != nil {
		if logo != nil {
			if _, err := c.db.Exec(`UPDATE companies SET name=$1, logo=$2 WHERE id=$3`, name, *logo, existing.ID); err != nil {
				return 0, false, err
			}
		} else if _, err := c.db.Exec(`UPDATE companies SET name=$1 WHERE id=$3`, name, existing.ID); err != nil {
			return 0, false, err
		}
		return existing.ID, false, nil
	}
	var id int64
	if err := c.db.QueryRow(`INSERT INTO companies(name, nkey, logo) VALUES($1,$2,$3) RETURNING id`, name, nkey, logo).Scan(&id); err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// scopeExecer is anything that can run parameterless-ish DML: *sql.DB and
// *sql.Tx both satisfy it, so the same insert helper works inside and outside
// transactions.
type scopeExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// insertScopeRule inserts one parsed scope rule for the company, doing nothing
// when an equivalent rule already exists. It reports whether a row was inserted.
func (c *CompanyStore) insertScopeRule(ex scopeExecer, companyID int64, p ParsedScope, reason string) (bool, error) {
	switch p.Kind {
	case "domain":
		res, err := ex.Exec(`
			INSERT INTO company_scope(company_id, kind, domain, raw, reason)
			VALUES($1,'domain',$2,$3,$4)
			ON CONFLICT (company_id, domain) DO NOTHING`,
			companyID, p.Domain, p.Raw, reason)
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	case "ip", "cidr":
		res, err := ex.Exec(`
			INSERT INTO company_scope(company_id, kind, net, raw, reason)
			VALUES($1,$2,$3,$4,$5)
			ON CONFLICT (company_id, net) DO NOTHING`,
			companyID, p.Kind, p.Net, p.Raw, reason)
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	case "icp", "keyword":
		res, err := ex.Exec(`
			INSERT INTO company_scope(company_id, kind, value, raw, reason)
			VALUES($1,$2,$3,$4,$5)
			ON CONFLICT (company_id, kind, value) DO NOTHING`,
			companyID, p.Kind, p.Value, p.Raw, reason)
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	default:
		return false, fmt.Errorf("unsupported scope kind: %s", p.Kind)
	}
}

// AddScope parses each line as a company scope rule and inserts it for the
// company. Rules that fail parsing or validation are counted as invalid with a
// message returned in errMsgs; duplicates are skipped rather than errored.
func (c *CompanyStore) AddScope(companyID int64, lines []string, reason string) (added, skipped, invalid int, errMsgs []string) {
	for _, raw := range lines {
		parsed, err := ParseScopeInput(ScopeInput{Value: raw})
		if err != nil {
			invalid++
			errMsgs = append(errMsgs, fmt.Sprintf("%q: %v", raw, err))
			continue
		}
		if err := validateParsedScopeBounds([]ParsedScope{parsed}); err != nil {
			invalid++
			errMsgs = append(errMsgs, fmt.Sprintf("%q: %v", raw, err))
			continue
		}
		inserted, err := c.insertScopeRule(c.db, companyID, parsed, reason)
		if err != nil {
			invalid++
			errMsgs = append(errMsgs, fmt.Sprintf("%q: %v", raw, err))
			continue
		}
		if inserted {
			added++
		} else {
			skipped++
		}
	}
	return added, skipped, invalid, errMsgs
}

// ListCompanies returns every company with its scope rules and asset count.
func (c *CompanyStore) ListCompanies() ([]*CompanyWithScope, error) {
	rows, err := c.db.Query(`SELECT id, name, nkey, logo FROM companies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck
	var out []*CompanyWithScope
	for rows.Next() {
		var comp Company
		var logo sql.NullString
		if err := rows.Scan(&comp.ID, &comp.Name, &comp.NKey, &logo); err != nil {
			return nil, err
		}
		if logo.Valid {
			comp.Logo = &logo.String
		}
		scope, err := c.scopeRulesForCompany(comp.ID)
		if err != nil {
			return nil, err
		}
		assetCount, err := c.assetCountForCompany(comp.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, &CompanyWithScope{Company: comp, Scope: scope, AssetCount: assetCount})
	}
	return out, rows.Err()
}

func (c *CompanyStore) scopeRulesForCompany(companyID int64) ([]ScopeRule, error) {
	rows, err := c.db.Query(`SELECT id, kind, domain, net::text, value, raw, reason FROM company_scope WHERE company_id=$1 ORDER BY id`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck
	var out []ScopeRule
	for rows.Next() {
		var r ScopeRule
		if err := rows.Scan(&r.ID, &r.Kind, &r.Domain, &r.Net, &r.Value, &r.Raw, &r.Reason); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (c *CompanyStore) assetCountForCompany(companyID int64) (int, error) {
	var n int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE company_id=$1`, companyID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// GetScope returns all scope rules for one company.
func (c *CompanyStore) GetScope(companyID int64) ([]ScopeRule, error) {
	return c.scopeRulesForCompany(companyID)
}

// CreateCompanyWithScope creates a company and its initial scope rules in one
// transaction. It reports ErrCompanyNameConflict when a company with the same
// normalized name already exists. Invalid scope rules are collected in
// validationErrors and skipped; valid rules are inserted (duplicates skipped).
func (c *CompanyStore) CreateCompanyWithScope(name string, logo string, scope []ScopeInput, reason string) (id int64, added, skipped, invalid int, validationErrors []string, err error) {
	nkey := companyNKey(name)
	if nkey == "" {
		return 0, 0, 0, 0, nil, fmt.Errorf("company name cannot be empty")
	}
	if err := ValidateCompanyScopeInputBounds(scope); err != nil {
		return 0, 0, 0, 0, nil, err
	}
	tx, err := c.db.Begin()
	if err != nil {
		return 0, 0, 0, 0, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return 0, 0, 0, 0, nil, err
	}
	if err := tx.QueryRow(`INSERT INTO companies(name, nkey, logo) VALUES($1,$2,$3) RETURNING id`, name, nkey, logo).Scan(&id); err != nil {
		if isCompanyNameConflict(err) {
			return 0, 0, 0, 0, nil, ErrCompanyNameConflict
		}
		return 0, 0, 0, 0, nil, err
	}
	for _, input := range scope {
		parsed, perr := ParseScopeInput(input)
		if perr != nil {
			invalid++
			validationErrors = append(validationErrors, fmt.Sprintf("%q: %v", input.Value, perr))
			continue
		}
		if err := validateParsedScopeBounds([]ParsedScope{parsed}); err != nil {
			invalid++
			validationErrors = append(validationErrors, fmt.Sprintf("%q: %v", input.Value, err))
			continue
		}
		inserted, ierr := c.insertScopeRule(tx, id, parsed, reason)
		if ierr != nil {
			invalid++
			validationErrors = append(validationErrors, fmt.Sprintf("%q: %v", input.Value, ierr))
			continue
		}
		if inserted {
			added++
		} else {
			skipped++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, 0, nil, err
	}
	return id, added, skipped, invalid, validationErrors, nil
}

// addScopeInputsChecked inserts parsed scope rules inside an open transaction,
// reporting added/skipped/invalid counts and per-rule validation errors.
func (c *CompanyStore) addScopeInputsChecked(tx *sql.Tx, companyID int64, inputs []ScopeInput, reason string) (added, skipped, invalid int, validationErrors []string, err error) {
	for _, input := range inputs {
		parsed, perr := ParseScopeInput(input)
		if perr != nil {
			invalid++
			validationErrors = append(validationErrors, fmt.Sprintf("%q: %v", input.Value, perr))
			continue
		}
		if err := validateParsedScopeBounds([]ParsedScope{parsed}); err != nil {
			invalid++
			validationErrors = append(validationErrors, fmt.Sprintf("%q: %v", input.Value, err))
			continue
		}
		inserted, ierr := c.insertScopeRule(tx, companyID, parsed, reason)
		if ierr != nil {
			invalid++
			validationErrors = append(validationErrors, fmt.Sprintf("%q: %v", input.Value, ierr))
			continue
		}
		if inserted {
			added++
		} else {
			skipped++
		}
	}
	return added, skipped, invalid, validationErrors, nil
}

// AddScopeInputsChecked adds scope rules to an existing company. Returns counts
// of added, skipped (duplicates), invalid rules and per-rule validation errors.
func (c *CompanyStore) AddScopeInputsChecked(companyID int64, rules []ScopeInput, reason string) (added, skipped, invalid int, validationErrors []string, err error) {
	if err := ValidateCompanyScopeInputBounds(rules); err != nil {
		return 0, 0, 0, nil, err
	}
	tx, err := c.db.Begin()
	if err != nil {
		return 0, 0, 0, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return 0, 0, 0, nil, err
	}
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM companies WHERE id=$1)`, companyID).Scan(&exists); err != nil {
		return 0, 0, 0, nil, err
	}
	if !exists {
		return 0, 0, 0, nil, ErrCompanyNotFound
	}
	added, skipped, invalid, validationErrors, err = c.addScopeInputsChecked(tx, companyID, rules, reason)
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, 0, nil, err
	}
	return added, skipped, invalid, validationErrors, nil
}

// UpdateScopeInputsChecked replaces a company's entire scope with the given
// rules, reporting added/invalid counts and per-rule error messages.
func (c *CompanyStore) UpdateScopeInputsChecked(companyID int64, scope []ScopeInput, reason string) (added, invalid int, errs []string, mutationErr error) {
	tx, err := c.db.Begin()
	if err != nil {
		return 0, 0, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return 0, 0, nil, err
	}
	if _, err := tx.Exec(`DELETE FROM company_scope WHERE company_id=$1`, companyID); err != nil {
		return 0, 0, nil, err
	}
	added, _, invalid, validationErrors, err := c.addScopeInputsChecked(tx, companyID, scope, reason)
	if err != nil {
		return 0, 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, nil, err
	}
	return added, invalid, validationErrors, nil
}

// MalformedIPAssetWarning reports IP-type assets whose address cannot be parsed
// as an inet, so IP/CIDR scope rules will never match them.
func (c *CompanyStore) MalformedIPAssetWarning() (string, error) {
	var cnt int
	if err := c.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='ip' AND ip IS NOT NULL AND ip <> '' AND try_inet(ip) IS NULL`).Scan(&cnt); err != nil {
		return "", err
	}
	if cnt == 0 {
		return "", nil
	}
	return fmt.Sprintf("%d IP-type assets have unparsable IP addresses; IP/CIDR scope rules will not match them", cnt), nil
}

// isCompanyNameConflict reports a PostgreSQL unique violation on companies.nkey.
func isCompanyNameConflict(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// RecomputeAttribution rebuilds derived asset->company attribution from the
// latest committed company_scope rules for assets whose company_source is
// 'scope'. Explicit associations are never touched.
func (c *CompanyStore) RecomputeAttribution() error {
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCompanyScopeMutation(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE assets a
		SET company_id = cs.company_id, updated_at = now()
		FROM company_scope cs
		WHERE a.company_source = 'scope'
		  AND a.domain IS NOT NULL
		  AND cs.kind = 'domain'
		  AND lower(cs.domain) = lower(a.domain)
		  AND (a.company_id IS NULL OR a.company_id <> cs.company_id)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE assets a
		SET company_id = cs.company_id, updated_at = now()
		FROM company_scope cs
		WHERE a.company_source = 'scope'
		  AND a.icp IS NOT NULL AND a.icp <> ''
		  AND cs.kind = 'icp'
		  AND lower(cs.value) = lower(a.icp)
		  AND (a.company_id IS NULL OR a.company_id <> cs.company_id)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE assets a
		SET company_id = cs.company_id, updated_at = now()
		FROM company_scope cs
		WHERE a.company_source = 'scope'
		  AND a.type = 'ip'
		  AND a.ip IS NOT NULL
		  AND try_inet(a.ip) IS NOT NULL
		  AND cs.kind IN ('ip', 'cidr')
		  AND try_inet(a.ip) >>= cs.net
		  AND (a.company_id IS NULL OR a.company_id <> cs.company_id)`); err != nil {
		return err
	}
	return tx.Commit()
}