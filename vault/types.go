package vault

import (
	"github.com/tacenva/tacenva-core/snapshot"
	"github.com/tacenva/tacenva-core/sync"
	"github.com/tacenva/tacpass-core/vaultrecord"
)

const syncEntityVault = "vault"

type baseService struct {
	repository         *repository
	vaultRecordService *vaultrecord.Service
	syncService        *sync.Service
	coordinator        *snapshot.Coordinator
}

func NewBaseService(
	repository *repository,
	vaultRecordService *vaultrecord.Service,
	syncService *sync.Service,
	coordinator *snapshot.Coordinator,
) *baseService {
	return &baseService{
		repository:         repository,
		vaultRecordService: vaultRecordService,
		syncService:        syncService,
		coordinator:        coordinator,
	}
}
