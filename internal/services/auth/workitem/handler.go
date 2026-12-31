package workitem

import (
	"context"

	maps "github.com/otpki/otpki-pkg/maps"

	authPB "github.com/otpki/otpki/gen/otpki/common/auth/v1"
)

type Handler interface {
	OnWorkItemApproved(ctx context.Context, workItem *authPB.WorkItem) error
	OnWorkItemRejected(ctx context.Context, workItem *authPB.WorkItem) error
}

type HandlerRegistry struct {
	handlers *maps.Map[authPB.Resource, []Handler]
}

func NewHandlerRegistry() *HandlerRegistry {
	return &HandlerRegistry{
		handlers: maps.New[authPB.Resource, []Handler](),
	}
}

func (r *HandlerRegistry) Register(rt authPB.Resource, h Handler) {
	existing, _ := r.handlers.Load(rt)
	r.handlers.Store(rt, append(existing, h))
}

func (r *HandlerRegistry) Get(rt authPB.Resource) ([]Handler, bool) {
	return r.handlers.Load(rt)
}
