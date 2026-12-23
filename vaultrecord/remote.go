package vaultrecord

import (
	"strings"

	"github.com/tacenva/database"
	"github.com/tacenva/tacenva-core/genericerror"
	"github.com/tacenva/tacpass-core/contract"

	tacenvacontract "github.com/tacenva/tacenva-core/contract"
	tacenvaentity "github.com/tacenva/tacenva-core/entity"
)

type Remote struct {
	*baseService

	vaultDir        string
	vaultRecordFile *database.DatabaseFile
	sotID           *string

	vaultAccessExists func(
		vaultID string,
		accessGroupID string,
	) (bool, error)
}

func NewRemoteService(
	baseService *baseService,
	vaultAccessExists func(
		vaultID string,
		accessGroupID string,
	) (bool, error),
) *Remote {
	return &Remote{
		baseService:       baseService,
		vaultAccessExists: vaultAccessExists,
	}
}

func (s *Remote) SetConfig(
	vaultDir string,
	sotID string,
) {
	s.vaultDir = vaultDir
	s.sotID = &sotID
}

func (s *Remote) GetBlob(
	authorizer *tacenvaentity.User,
	vaultID string,
	sotID string,
) ([]byte, error) {
	if !authorizer.IsApproved() {
		return nil, ErrForbidden
	}

	vaultID = strings.TrimSpace(vaultID)
	if vaultID == "" {
		return nil, ErrVaultIDEmpty
	}

	db := database.New(s.vaultDir)

	blob, err := db.ReadMetadataOnly(vaultID)
	if err != nil {
		return nil, err
	}

	return blob, nil
}

func (s *Remote) StoreBlob(
	authorizer *tacenvaentity.User,
	vaultID string,
	data []byte,
) error {
	s.coordinator.BeginWrite()
	defer s.coordinator.EndWrite()

	if err := s.verifyWriterAccess(authorizer); err != nil {
		return err
	}

	vaultID = strings.TrimSpace(vaultID)
	if vaultID == "" {
		return ErrVaultIDEmpty
	}

	db := database.New(s.vaultDir)

	return db.Write(vaultID, data)
}

func (s *Remote) GetChangesAfter(
	vaultID string,
	changeMetadata *tacenvacontract.ChangeMetadata,
) (*contract.PendingVaultRecordChange, error) {
	return s.repository.GetChangesAfter(
		s.vaultDir,
		vaultID,
		*s.sotID,
		changeMetadata,
	)
}

func (s *Remote) SyncOnSot(
	authorizer *tacenvaentity.User,
	vaultID string,
	// changeMetadata *tacenvacontract.ChangeMetadata,
	replicaChanges *contract.PendingVaultRecordChange,
) error {
	s.coordinator.BeginWrite()
	defer s.coordinator.EndWrite()

	vaultID = strings.TrimSpace(vaultID)
	if vaultID == "" {
		return genericerror.ErrRequired("vault id")
	}

	if err := s.verifyVaultAccess(
		authorizer,
		vaultID,
	); err != nil {
		return err
	}

	return s.repository.SyncOnSot(
		authorizer,
		s.vaultDir,
		*s.sotID,
		vaultID,
		replicaChanges.Metadata,
		replicaChanges,
	)
}

func (s *Remote) GetChangeCount(
	vaultID string,
	startID string,
) (int64, error) {
	return s.repository.GetChangeCount(
		*s.sotID,
		vaultID,
		startID,
	)
}

func (s *Remote) GetSyncLatestChangeId(
	vaultID string,
) (string, error) {
	return s.repository.GetSyncLatestChangeId(
		*s.sotID,
		vaultID,
	)
}
