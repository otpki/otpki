package api

import (
	"github.com/otpki/otpki/internal/services/auth/workitem"
)

type ServiceHandler struct {
	*ServiceHandlerLimited
}

func NewServiceHandler(workItemStore workitem.Store) *ServiceHandler {
	return &ServiceHandler{ServiceHandlerLimited: NewServiceHandlerLimited(workItemStore)}
}
