package plugin

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	auth "github.com/otpki/otpki/gen/otpki/common/auth/v1"
)

type PermissionContributor interface {
	Permissions() PermissionCatalog
}

type PermissionAction struct {
	Value auth.Action
	Label string
}

type PermissionResource struct {
	Value   auth.Resource
	Label   string
	Actions []PermissionAction

	// AllowCoreAlias permits a plugin to claim a deprecated core enum symbol
	// during a compatibility migration.
	AllowCoreAlias bool
}

type PermissionCatalog struct {
	resources    map[auth.Resource]PermissionResource
	actionLabels map[auth.Action]string
}

func NewPermissionCatalog(resources ...PermissionResource) (PermissionCatalog, error) {
	catalog := PermissionCatalog{
		resources:    make(map[auth.Resource]PermissionResource, len(resources)),
		actionLabels: make(map[auth.Action]string),
	}
	for _, resource := range resources {
		if err := catalog.Add(resource); err != nil {
			return PermissionCatalog{}, err
		}
	}
	return catalog, nil
}

func MustPermissionCatalog(resources ...PermissionResource) PermissionCatalog {
	catalog, err := NewPermissionCatalog(resources...)
	if err != nil {
		panic(err)
	}
	return catalog
}

func (c *PermissionCatalog) Add(resource PermissionResource) error {
	if c == nil {
		return fmt.Errorf("permission catalog is nil")
	}
	if resource.Value == auth.Resource_RESOURCE_UNSPECIFIED {
		return fmt.Errorf("permission resource value must not be unspecified")
	}
	if coreName, exists := auth.Resource_name[int32(resource.Value)]; exists && !resource.AllowCoreAlias {
		return fmt.Errorf("permission resource value %d collides with core enum %s", resource.Value, coreName)
	}
	if resource.Label == "" {
		return fmt.Errorf("permission resource %d requires a label", resource.Value)
	}
	if len(resource.Actions) == 0 {
		return fmt.Errorf("permission resource %q requires at least one action", resource.Label)
	}

	actions := make(map[auth.Action]struct{}, len(resource.Actions))
	normalizedActions := make([]PermissionAction, len(resource.Actions))
	for index, action := range resource.Actions {
		if action.Value == auth.Action_ACTION_UNSPECIFIED {
			return fmt.Errorf("permission resource %q contains an unspecified action", resource.Label)
		}
		if canonical, core := ActionLabel(action.Value); core {
			if action.Label != "" && action.Label != canonical {
				return fmt.Errorf(
					"permission resource %q action %d label %q conflicts with core label %q",
					resource.Label,
					action.Value,
					action.Label,
					canonical,
				)
			}
			action.Label = canonical
		} else if action.Label == "" {
			return fmt.Errorf("permission resource %q action %d requires a label", resource.Label, action.Value)
		}
		if _, exists := actions[action.Value]; exists {
			return fmt.Errorf("permission resource %q contains duplicate action %d", resource.Label, action.Value)
		}
		if previous, exists := c.actionLabels[action.Value]; exists && previous != action.Label {
			return fmt.Errorf(
				"permission action value %d has conflicting labels %q and %q",
				action.Value,
				previous,
				action.Label,
			)
		}
		actions[action.Value] = struct{}{}
		normalizedActions[index] = action
	}

	if c.resources == nil {
		c.resources = make(map[auth.Resource]PermissionResource)
	}
	if c.actionLabels == nil {
		c.actionLabels = make(map[auth.Action]string)
	}
	if previous, exists := c.resources[resource.Value]; exists {
		return fmt.Errorf("permission resource value %d is already registered as %q", resource.Value, previous.Label)
	}

	resource.Actions = normalizedActions
	slices.SortFunc(resource.Actions, func(a, b PermissionAction) int {
		return cmp.Compare(a.Value, b.Value)
	})
	c.resources[resource.Value] = resource
	for _, action := range resource.Actions {
		c.actionLabels[action.Value] = action.Label
	}
	return nil
}

func (c *PermissionCatalog) Merge(other PermissionCatalog) error {
	if c == nil {
		return fmt.Errorf("permission catalog is nil")
	}
	for _, resource := range other.Resources() {
		if err := c.Add(resource); err != nil {
			return err
		}
	}
	return nil
}

func (c *PermissionCatalog) Clone() PermissionCatalog {
	clone := PermissionCatalog{
		resources:    maps.Clone(c.resources),
		actionLabels: maps.Clone(c.actionLabels),
	}
	for key, resource := range clone.resources {
		resource.Actions = append([]PermissionAction(nil), resource.Actions...)
		clone.resources[key] = resource
	}
	return clone
}

func (c *PermissionCatalog) Get(resource auth.Resource) (PermissionResource, bool) {
	definition, ok := c.resources[resource]
	if !ok {
		return PermissionResource{}, false
	}
	definition.Actions = append([]PermissionAction(nil), definition.Actions...)
	return definition, true
}

func (c *PermissionCatalog) Resources() []PermissionResource {
	resources := make([]PermissionResource, 0, len(c.resources))
	for _, resource := range c.resources {
		resource.Actions = append([]PermissionAction(nil), resource.Actions...)
		resources = append(resources, resource)
	}
	slices.SortFunc(resources, func(a, b PermissionResource) int {
		return cmp.Compare(a.Value, b.Value)
	})
	return resources
}

func ResourceLabel(resource auth.Resource) (string, bool) {
	name, ok := auth.Resource_name[int32(resource)]
	return humanizeEnum(name, "RESOURCE_"), ok
}

func ActionLabel(action auth.Action) (string, bool) {
	name, ok := auth.Action_name[int32(action)]
	return humanizeEnum(name, "ACTION_"), ok
}

func humanizeEnum(value, prefix string) string {
	words := strings.Fields(strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(value, prefix), "_", " ")))
	for index, word := range words {
		words[index] = strings.ToUpper(word[:1]) + word[1:]
	}
	return strings.Join(words, " ")
}
