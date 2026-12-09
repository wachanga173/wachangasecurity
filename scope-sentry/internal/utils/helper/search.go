// Package helper -----------------------------
// @file      : search.go
// @author    : Autumn
// @contact   : rainy-autumn@outlook.com
// @time      : 2025/5/2 14:34
// -------------------------------------------
package helper

import (
	"errors"
	"fmt"
	"github.com/Autumn-27/ScopeSentry/internal/logger"
	"regexp"
	"strings"
	"sync"

	"github.com/Autumn-27/ScopeSentry/internal/models"
)

// SearchKey defines field mapping relationships for different data types
var SearchKey = map[string]map[string]string{
	"SensitiveResult": {
		"url":   "url",
		"sname": "sid",
		"body":  "body",
		"info":  "match",
		"md5":   "md5",
	},
	"DirScanResult": {
		"statuscode": "status",
		"url":        "url",
		"redirect":   "msg",
		"length":     "length",
	},
	"vulnerability": {
		"url":      "url",
		"vulname":  "vulname",
		"matched":  "matched",
		"request":  "request",
		"response": "response",
		"level":    "level",
	},
	"subdomain": {
		"domain": "host",
		"ip":     "ip",
		"type":   "type",
		"value":  "value",
	},
	"asset": {
		"app":        "technologies",
		"body":       "body",
		"header":     "rawheaders",
		"title":      "title",
		"statuscode": "statuscode",
		"icon":       "faviconmmh3",
		"ip":         "ip",
		"domain":     "host",
		"port":       "port",
		"service":    "service",
		"banner":     "metadata",
		"type":       "type",
	},
	"SubdomainTakerResult": {
		"domain":   "input",
		"value":    "value",
		"type":     "cname",
		"response": "response",
	},
	"UrlScan": {
		"url":      "output",
		"input":    "input",
		"source":   "source",
		"resultId": "resultId",
		"type":     "outputtype",
	},
	"PageMonitoring": {
		"url":      "url",
		"hash":     "hash",
		"diff":     "diff",
		"response": "response",
	},
	"crawler": {
		"url":      "url",
		"method":   "method",
		"body":     "body",
		"resultId": "resultId",
	},
	"RootDomain": {
		"domain":  "domain",
		"icp":     "icp",
		"company": "company",
	},
	"app": {
		"name":        "name",
		"icp":         "icp",
		"company":     "company",
		"category":    "category",
		"description": "description",
		"url":         "url",
		"apk":         "apk",
	},