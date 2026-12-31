package local

type Service struct{}

func NewService() *Service {
	return &Service{}
}

func (s *Service) Version() string {
	return appVersion
}
