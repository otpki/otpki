package permissioncatalog

import (
	"cmp"
	"slices"

	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
	compiletime "github.com/otpki/otpki/pkg/sdk/plugin"
	"github.com/samber/oops"
)

// Catalog combines permission pairs discovered from @auth annotations with
// explicit compile-time plugin metadata. Explicit metadata is required for
// numeric resource or action values that are absent from the core protobuf
// enums. It can also declare permissions enforced manually by raw HTTP, TCP, or
// UDP handlers, where no annotated service interface exists.
type Catalog struct {
	resources map[authPB.Resource]*authPB.ResourceActions
}

func New(registry *compiletime.Registry) (*Catalog, error) {
	pluginCatalog := compiletime.PermissionCatalog{}
	if registry != nil {
		pluginCatalog = registry.Permissions()
	}

	combined := cloneResourceActions(ResourceActions)
	for _, definition := range pluginCatalog.Resources() {
		annotated := combined[definition.Value]
		declared := make(map[authPB.Action]struct{}, len(definition.Actions))
		for _, action := range definition.Actions {
			declared[action.Value] = struct{}{}
		}
		for _, action := range annotated {
			if _, ok := declared[action]; !ok {
				return nil, oops.Errorf(
					"permission resource %q metadata is missing annotated action %d",
					definition.Label,
					action,
				)
			}
		}
		for _, action := range definition.Actions {
			if !slices.Contains(annotated, action.Value) {
				annotated = append(annotated, action.Value)
			}
		}
		slices.SortFunc(annotated, cmp.Compare)
		combined[definition.Value] = annotated
	}

	resourceValues := make([]authPB.Resource, 0, len(combined))
	for resource := range combined {
		resourceValues = append(resourceValues, resource)
	}
	slices.SortFunc(resourceValues, cmp.Compare)

	resources := make(map[authPB.Resource]*authPB.ResourceActions, len(resourceValues))
	for _, resource := range resourceValues {
		actions := combined[resource]
		definition, pluginOwned := pluginCatalog.Get(resource)

		label, err := resourceLabel(resource, definition, pluginOwned)
		if err != nil {
			return nil, err
		}
		actionMetadata, err := buildActionMetadata(resource, actions, definition, pluginOwned)
		if err != nil {
			return nil, err
		}
		resources[resource] = &authPB.ResourceActions{
			Resource:       resource,
			Actions:        append([]authPB.Action(nil), actions...),
			Label:          label,
			ActionMetadata: actionMetadata,
		}
	}

	return &Catalog{resources: resources}, nil
}

func (c *Catalog) Resources() []*authPB.ResourceActions {
	if c == nil {
		return nil
	}
	resourceValues := make([]authPB.Resource, 0, len(c.resources))
	for resource := range c.resources {
		resourceValues = append(resourceValues, resource)
	}
	slices.SortFunc(resourceValues, cmp.Compare)

	resources := make([]*authPB.ResourceActions, 0, len(resourceValues))
	for _, resource := range resourceValues {
		definition := c.resources[resource]
		actionMetadata := make([]*authPB.ActionMetadata, len(definition.ActionMetadata))
		for index, metadata := range definition.ActionMetadata {
			actionMetadata[index] = &authPB.ActionMetadata{Action: metadata.Action, Label: metadata.Label}
		}
		resources = append(resources, &authPB.ResourceActions{
			Resource:       definition.Resource,
			Actions:        append([]authPB.Action(nil), definition.Actions...),
			Label:          definition.Label,
			ActionMetadata: actionMetadata,
		})
	}
	return resources
}

func (c *Catalog) ValidatePermission(permissionValue *authPB.Permission) error {
	if permissionValue == nil {
		return oops.Errorf("permission is nil")
	}
	if c == nil {
		return oops.Errorf("permission catalog is nil")
	}
	resource := permissionValue.ResourceType
	action := permissionValue.ActionType
	if resource == authPB.Resource_RESOURCE_UNSPECIFIED {
		if action == authPB.Action_ACTION_UNSPECIFIED {
			return nil
		}
		for _, definition := range c.resources {
			if slices.Contains(definition.Actions, action) {
				return nil
			}
		}
		return oops.Errorf("permission action %d is not compiled into this application", action)
	}

	definition, exists := c.resources[resource]
	if !exists {
		return oops.Errorf("permission resource %d is not compiled into this application", resource)
	}
	if action == authPB.Action_ACTION_UNSPECIFIED || slices.Contains(definition.Actions, action) {
		return nil
	}
	return oops.Errorf("action %d is not valid for permission resource %d", action, resource)
}

func cloneResourceActions(source map[authPB.Resource][]authPB.Action) map[authPB.Resource][]authPB.Action {
	clone := make(map[authPB.Resource][]authPB.Action, len(source))
	for resource, actions := range source {
		clone[resource] = append([]authPB.Action(nil), actions...)
		slices.SortFunc(clone[resource], cmp.Compare)
	}
	return clone
}

func resourceLabel(
	resource authPB.Resource,
	definition compiletime.PermissionResource,
	pluginOwned bool,
) (string, error) {
	if pluginOwned {
		return definition.Label, nil
	}
	label, ok := compiletime.ResourceLabel(resource)
	if !ok {
		return "", oops.Errorf(
			"permission resource %d is not defined by the core enum and has no compile-time metadata",
			resource,
		)
	}
	return label, nil
}

func buildActionMetadata(
	resource authPB.Resource,
	actions []authPB.Action,
	definition compiletime.PermissionResource,
	pluginOwned bool,
) ([]*authPB.ActionMetadata, error) {
	contributedLabels := make(map[authPB.Action]string)
	if pluginOwned {
		for _, action := range definition.Actions {
			contributedLabels[action.Value] = action.Label
		}
	}

	metadata := make([]*authPB.ActionMetadata, 0, len(actions))
	for _, action := range actions {
		var label string
		if coreLabel, core := compiletime.ActionLabel(action); core {
			label = coreLabel
		} else {
			label = contributedLabels[action]
		}
		if label == "" {
			return nil, oops.Errorf(
				"permission resource %d uses action %d without compile-time metadata",
				resource,
				action,
			)
		}
		metadata = append(metadata, &authPB.ActionMetadata{
			Action: action,
			Label:  label,
		})
	}
	return metadata, nil
}
