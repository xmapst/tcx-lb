package control

import (
	"fmt"
	"os"

	"go.yaml.in/yaml/v4"
)

// LoadFile reads and compiles a fresh YAML document. It replaces cfg only
// after the entire configuration has passed validation.
func (cfg *Config) LoadFile(path string) ([]InterfacePlan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Load(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := rejectNulls(&doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var next Config
	next.initConntrack()
	if err := doc.Load(&next, yaml.WithKnownFields(), yaml.WithUniqueKeys()); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	plans, err := next.Compile()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	*cfg = next
	return plans, nil
}

// UnmarshalYAML distinguishes an omitted weight from an explicit zero.
func (a *BackendAddress) UnmarshalYAML(node *yaml.Node) error {
	type address BackendAddress
	a.Weight = defaultBackendWeight
	return node.Load((*address)(a), yaml.WithKnownFields(), yaml.WithUniqueKeys())
}

// rejectNulls prevents YAML from silently dropping null entries in slices of
// structs. A stray dash must not turn a reload into an empty configuration.
func rejectNulls(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" {
		return fmt.Errorf("line %d: unexpected null, omit optional fields or use an explicit empty list", n.Line)
	}
	for _, child := range n.Content {
		if err := rejectNulls(child); err != nil {
			return err
		}
	}
	return nil
}
