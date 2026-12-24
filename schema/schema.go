// Package schema holds the JSON schemas of the files the CLI reads. Each agent and identity adapter has the schema of
// its own entry, in agents/ and identities/, so an option of one is refused under another.
package schema

import "embed"

// Files holds every schema, under the paths their $ref use.
//
//go:embed *.schema.json agents/*.schema.json identities/*.schema.json
var Files embed.FS
