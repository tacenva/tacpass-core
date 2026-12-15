package app

import (
	"github.com/tacenva/tacenva-core/accesscontrol"
	tacenvaapp "github.com/tacenva/tacenva-core/app"
	"github.com/tacenva/tacenva-core/auth"
	"github.com/tacenva/tacenva-core/backup"
	"github.com/tacenva/tacenva-core/config"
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
	backupDB *gorm.DB,
	cfg *config.Config,
) (*Services, error) {
	tacenvaService, err := tacenvaapp.NewServices(
		appDB,
		backupDB,
		cfg,
	)
	if err != nil {
		return nil, err
	}

	vaultAccessService := vaultaccess.NewService(
		vaultaccess.NewRepository(appDB),
		tacenvaService.AccessControl.PublicKeyOfGroups,
		tacenvaService.AccessControl.List,
		tacenvaService.AccessControl.SyncGroups,
	)

	vaultService := vault.NewService(
		vault.NewRepository(appDB),
		vaultAccessService,
		tacenvaService.SyncService,
		tacenvaService.Coordinator,
	)

	vaultRecordService := vaultService.GetVaultRecordService()

	return &Services{
		Auth:          tacenvaService.Auth,
		AccessControl: tacenvaService.AccessControl,
		Vault:         vaultService,
		VaultAccess:   vaultAccessService,
		VaultRecord:   vaultRecordService,
		Backup:        tacenvaService.BackupService,
	}, nil
}
