package publishers

import (
	"context"

	"buf.build/go/protovalidate"
	publisherv1 "github.com/otpki/otpki/gen/otpki/common/core/publisher/v1"
	plugins "github.com/otpki/otpki/pkg/sdk/plugin/publisher"
)

type Registry struct {
	specs map[string]plugins.PublisherSpec
}

func NewRegistry(specs ...plugins.PublisherSpec) Registry {
	registry := Registry{specs: make(map[string]plugins.PublisherSpec, len(specs))}
	for _, spec := range specs {
		registry.specs[spec.PublisherType] = spec
	}
	return registry
}

func (r Registry) Spec(publisherType string) (plugins.PublisherSpec, bool) {
	spec, ok := r.specs[publisherType]
	return spec, ok
}

func (r Registry) ValidatePublisher(ctx context.Context, publisher *publisherv1.Publisher, validator protovalidate.Validator) error {
	if publisher == nil {
		return ErrPublisherInvalidData.New(ctx, "publisher is required")
	}
	spec, ok := r.Spec(publisher.GetPublisherType())
	if !ok {
		return ErrPublisherInvalidData.Errorf(ctx, "unsupported publisher type %q", publisher.GetPublisherType())
	}
	if publisher.GetConfigData() == nil {
		return ErrPublisherInvalidData.New(ctx, "publisher configuration is required")
	}
	config := spec.NewConfig()
	if config == nil {
		return ErrPublisherInvalidData.Errorf(ctx, "publisher type %q has no configuration type", publisher.GetPublisherType())
	}
	if err := publisher.GetConfigData().UnmarshalTo(config); err != nil {
		return ErrPublisherInvalidData.Wrapf(ctx, err, "configuration does not match publisher type %q", publisher.GetPublisherType())
	}
	if validator != nil {
		if err := validator.Validate(config); err != nil {
			return ErrPublisherInvalidData.Wrap(ctx, err)
		}
	}
	return nil
}
