// helper-------------------------------------
// @file      : shodan.go
// @author    : Autumn
// @contact   : rainy-autumn@outlook.com
// @time      : 2025/12/21 19:47
// -------------------------------------------

package helper

import (
	"fmt"
	"regexp"
	"strings"
)

// ConvertShodanToCustomQuery converts shodan query to project's custom search syntax
func ConvertShodanToCustomQuery(shodanQueryValue interface{}) string {
	var queries []string

	// Handle array type
	if arr, ok := shodanQueryValue.([]interface{}); ok {
		for _, item := range arr {
			if str, ok := item.(string); ok {
				converted := parseShodanQuery(str)
				if converted != "" {
					queries = append(queries, converted)
				}
			}
		}
		// Multiple conditions joined with &&
		if len(queries) > 0 {
			return strings.Join(queries, " && ")
		}
		return ""
	}

	// Handle string type
	if str, ok := shodanQueryValue.(string); ok {
		return parseShodanQuery(str)
	}

	return ""
}

// parseShodanQuery parses shodan query syntax, supports parentheses and logical operators
func parseShodanQuery(query string) string {
	query = strings.TrimSpace(query)
	if query == "" {
		return ""
	}

	// First handle parentheses, recursive parsing
	return parseShodanQueryWithBrackets(query)
}

// parseShodanQueryWithBrackets parses shodan query with brackets
func parseShodanQueryWithBrackets(query string) string {
	query = strings.TrimSpace(query)
	if query == "" {
		return ""
	}

	// Find and replace all bracket contents
	for {
		// Find outermost left parenthesis
		start := strings.Index(query, "(")
		if start == -1 {
			// No more brackets, parse logical expression
			break
		}

		// Find matching right parenthesis
		depth := 0
		end := -1
		for i := start; i < len(query); i++ {
			if query[i] == '(' {
				depth++
			} else if query[i] == ')' {
				depth--
				if depth == 0 {
					end = i
					break
				}
			}
		}

		if end == -1 {
			// Unmatched brackets, break and treat as normal query
			break
		}

		// Recursively parse bracket content
		innerQuery := query[start+1 : end]
		parsedInner := parseShodanQueryWithBrackets(innerQuery)

		// Replace bracket content with parsed result
		query = query[:start] + "(" + parsedInner + ")" + query[end+1:]
	}

	// All brackets processed, parse logical expression