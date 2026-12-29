package app

import (
	"fmt"
	"time"

	tacenvaapp "github.com/tacenva/tacenva-core/app"
	"github.com/tacenva/tacenva-core/entity"
	tacpassentity "github.com/tacenva/tacpass-core/entity"
	"gorm.io/gorm"
)

const (
	migrationModule        = "tacpass-core"
	migrationLatestVersion = 1
)

func Migrate(db *gorm.DB) error {
	if err := tacenvaapp.Migrate(db); err != nil {
		return err
	}

	return db.Transaction(func(tx *gorm.DB) error {
		var currentVersion int

		if err := tx.Model(&entity.SchemaMigration{}).
			Where("module = ?", migrationModule).
			Select("COALESCE(MAX(version), 0)").
			Scan(&currentVersion).Error; err != nil {
			return err
		}

		if currentVersion == migrationLatestVersion {
			return nil
		}

		if currentVersion > migrationLatestVersion {
			return fmt.Errorf(
				"database migration version %d is newer than supported version %d for %s",
				currentVersion,
				migrationLatestVersion,
				migrationModule,
			)
		}

		if currentVersion == 0 {
			models := []any{
				&tacpassentity.Vault{},
				&tacpassentity.VaultAccess{},
			}

			for _, model := range models {
				if !tx.Migrator().HasTable(model) {
					return fmt.Errorf(
						"initial schema incomplete: missing table for %T",
						model,
					)
				}
			}

			return tx.Create(&entity.SchemaMigration{
				Module:    migrationModule,
				Version:   1,
				Name:      "baseline_existing_schema",
				AppliedAt: time.Now(),
			}).Error
		}

		return fmt.Errorf(
			"no migration available for %s from version %d",
			migrationModule,
			currentVersion,
		)
	})
}
