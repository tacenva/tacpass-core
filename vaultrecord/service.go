package vaultrecord

import (
	"errors"

	"github.com/tacenva/tacenva-core/snapshot"
)

var (
	ErrForbidden       = errors.New("forbidden")
	ErrVaultIDEmpty    = errors.New("vault ID cannot be empty")
	ErrRecordIDEmpty   = errors.New("record ID cannot be empty")
	ErrRecordDataEmpty = errors.New("record data cannot be empty")
)

const syncEntityVaultRecord = "vault_record"

type Service struct {
	repository  *repository
	coordinator *snapshot.Coordinator

	Local  *Local
	Remote *Remote

	vaultAccessExists func(
		vaultID string,
		accessGroupID string,
	) (bool, error)
}

func NewService(
	repository *repository,
	vaultAccessExists func(
		vaultID string,
		accessGroupID string,
	) (bool, error),
	coordinator *snapshot.Coordinator,
) *Service {
	baseService := NewBaseService(
		repository,
		coordinator,
	)

	return &Service{
		repository:  repository,
		coordinator: coordinator,

		Local: NewLocalService(
			baseService,
		),

		Remote: NewRemoteService(
			baseService,
			vaultAccessExists,
		),

		vaultAccessExists: vaultAccessExists,
	}
}

// Destroy is called by an enclosing vault operation.
// The caller must already hold the snapshot write lock.
func (s *Service) Destroy(
	vaultDir string,
	vaultID string,
) error {
	return s.repository.Destroy(
		vaultDir,
		vaultID,
	)
}
