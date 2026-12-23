package vaultrecord

import (
	"github.com/tacenva/tacenva-core/snapshot"
)

type baseService struct {
	repository  *repository
	coordinator *snapshot.Coordinator
}

func NewBaseService(
	repository *repository,
	coordinator *snapshot.Coordinator,
) *baseService {
	return &baseService{
		repository:  repository,
		coordinator: coordinator,
	}
}
