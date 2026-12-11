// Package traffic provides SeedToolMetas and TrafficSearchDescription for the
// traffic host tools registered in the built-in tool catalog.
package traffic

// ToolMeta describes one traffic host tool for catalog seeding.
type ToolMeta struct {
	name        string
	description string
	schema      map[string]any
}

// InputSchema returns the JSON schema for the tool's input.
func (t ToolMeta) InputSchema() map[string]any { return t.schema }

// Name returns the tool name.
func (t ToolMeta) Name() string { return t.name }

// Description returns the tool description.
func (t ToolMeta) Description() string { return t.description }

// TrafficSearchDescription is the built-in description for the traffic_search tool.
const TrafficSearchDescription = "Query target traffic captured by the recording proxy"

var trafficSearchSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"host":   map[string]any{"type": "string", "description": "Filter by host substring"},
		"method": map[string]any{"type": "string", "description": "Filter by HTTP method"},
		"q":      map[string]any{"type": "string", "description": "Filter by URL/host/content-type substring"},
		"status": map[string]any{"type": "string", "description": "Filter by status code or class (e.g. 200, 4xx)"},
		"limit":  map[string]any{"type": "integer", "description": "Max rows to return (default 25, max 100)"},
	},
}

var trafficGetSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"id": map[string]any{"type": "string", "description": "Exchange ID returned by traffic_search"},
	},
	"required": []string{"id"},
}

// SeedToolMetas returns the traffic host tool metadata for catalog seeding.
func SeedToolMetas() []ToolMeta {
	return []ToolMeta{
		{
			name:        "traffic_search",
			description: TrafficSearchDescription,
			schema:      trafficSearchSchema,
		},
		{
			name:        "traffic_get",
			description: "Read the raw HTTP request and response for a captured traffic exchange by ID.",
			schema:      trafficGetSchema,
		},
	}
}
