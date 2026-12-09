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

// SeedToolMetas returns the traffic host tool metadata for catalog seeding.
func SeedToolMetas() []ToolMeta {
	return nil
}
