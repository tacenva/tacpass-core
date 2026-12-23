package app

import (
	"github.com/tacenva/tacenva-core/accesscontrol"
	tacenvaapp "github.com/tacenva/tacenva-core/app"
	"github.com/tacenva/tacenva-core/auth"
	"github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacpass-core/internal/vaultaccess"
	"github.com/tacenva/tacpass-core/vault"
	"github.com/tacenva/tacpass-core/vaultrecord"
	"gorm.io/gorm"
)

type Services struct {
	Auth          *auth.Service
	AccessControl *accesscontrol.Service
	Vault         *vault.Service
	VaultAccess   *vaultaccess.Service
	VaultRecord   *vaultrecord.Service

	Backup *backup.Service
}

func NewServices(
	appDB *gorm.DB,
	tacenvaService *tacenvaapp.Services,
) *Services {
	vaultAccessService := vaultaccess.NewService(
		vaultaccess.NewRepository(appDB),
		tacenvaService.AccessControl.PublicKeyOfGroups,
		tacenvaService.AccessControl.List,
		tacenvaService.AccessControl.SyncGroups,
	)

	vaultRecordService := vaultrecord.NewService(
		vaultrecord.NewRepository(
			appDB,
			tacenvaService.SyncService,
		),
		vaultAccessService.Exists,
		tacenvaService.Coordinator,
	)

	vaultService := vault.NewService(
		vault.NewRepository(appDB),
		vaultAccessService,
		vaultRecordService.Local,
		tacenvaService.SyncService,
		tacenvaService.Coordinator,
	)

	return &Services{
		Auth:          tacenvaService.Auth,
		AccessControl: tacenvaService.AccessControl,
		Vault:         vaultService,
		VaultAccess:   vaultAccessService,
		VaultRecord:   vaultRecordService,
		Backup:        tacenvaService.BackupService,
	}
}
