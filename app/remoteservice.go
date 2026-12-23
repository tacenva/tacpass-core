package app

import (
	"github.com/tacenva/tacenva-core/accesscontrol"
	tacenvaapp "github.com/tacenva/tacenva-core/app"
	"github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacpass-core/internal/vaultaccess"
	"github.com/tacenva/tacpass-core/vault"
	"github.com/tacenva/tacpass-core/vaultrecord"
	"gorm.io/gorm"
)

type RemoteServices struct {
	AccessControl *accesscontrol.Service
	VaultAccess   *vaultaccess.Service

	Vault       *vault.SotService
	VaultRecord *vaultrecord.Remote

	Backup *backup.Service
}

func NewRemoteServices(
	appDB *gorm.DB,
	tacenvaService *tacenvaapp.Services,
) *RemoteServices {
	vaultAccessService := vaultaccess.NewService(
		vaultaccess.NewRepository(appDB),
		tacenvaService.AccessControl.PublicKeyOfGroups,
		tacenvaService.AccessControl.List,
		tacenvaService.AccessControl.SyncGroups,
	)

	vaultrecordRepository := vaultrecord.NewRepository(
		appDB,
		tacenvaService.SyncService,
	)

	vaultrecordService := vaultrecord.NewService(
		vaultrecordRepository,
		vaultAccessService.Exists,
		tacenvaService.Coordinator,
	)

	vaultService := vault.NewSotService(
		vault.NewBaseService(
			vault.NewRepository(appDB),
			vaultrecordService.Local,
			tacenvaService.SyncService,
			tacenvaService.Coordinator,
		),
		vaultAccessService,
	)

	return &RemoteServices{
		AccessControl: tacenvaService.AccessControl,
		Vault:         vaultService,
		VaultAccess:   vaultAccessService,
		VaultRecord:   vaultrecordService.Remote,
		Backup:        tacenvaService.BackupService,
	}
}
