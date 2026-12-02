package dnsacme

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cdnca/cdnca/services/control-api/internal/fielderr"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// 节点管理 > DNS配置 can hold more DNS accounts than the default one (the
// top-level fields of the document, account id uuid.Nil): each CNAME domain
// names the account whose provider hosts it, so one platform can keep a
// domain at Cloudflare and another at DNSPod. Every account gets its own
// provider copy in each tenant scope; the default account keeps the copy id
// it always had, so CNAMEs allocated before stay where they are.

var (
	// ErrPlatformAccountInUse: CNAME domains still use the DNS account.
	ErrPlatformAccountInUse = errors.New("CNAME domains still use the DNS account")
	// ErrPlatformZoneAccountLocked: a CNAME domain with allocated CNAMEs keeps its DNS account.
	ErrPlatformZoneAccountLocked = errors.New("the CNAME domain has allocated CNAMEs and keeps its DNS account")
)

const platformAccountNameMax = 64

// platformAccountV is a DNS account of the document besides the default one.
type platformAccountV struct {
	ID           uuid.UUID         `json:"id"`
	DisplayID    int64             `json:"display_id"`
	Name         string            `json:"name"`
	ProviderType string            `json:"provider_type"`
	Identifiers  map[string]string `json:"identifiers,omitempty"`
	// The credential ciphertext is bound (AAD) to BindingID, see platformBinding.
	BindingID  uuid.UUID `json:"binding_id"`
	KeyID      string    `json:"key_id"`
	Ciphertext []byte    `json:"ciphertext"`
	Revision   int64     `json:"revision"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// PlatformAccount is a DNS account besides the default one, as the page shows it.
type PlatformAccount struct {
	ID           uuid.UUID         `json:"id"`
	DisplayID    int64             `json:"display_id"`
	Name         string            `json:"name"`
	ProviderType string            `json:"provider_type"`
	Identifiers  map[string]string `json:"identifiers"`
	SecretSaved  bool              `json:"secret_saved"`
	// Zones is the number of CNAME domains using the account.
	Zones     int       `json:"zones"`
	Revision  int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type PlatformAccountRequest struct {
	ID           uuid.UUID
	Name         string
	ProviderType string
	// Credentials replace the stored ones when present; nil keeps the stored
	// credentials (the provider type cannot change without new ones).
	Credentials      map[string]string
	ExpectedRevision int64
	IdempotencyKey   string
	RequestID        string
}

// platformSource is one configured DNS account: the default (ID uuid.Nil)
// or an additional one.
type platformSource struct {
	ID           uuid.UUID
	DisplayID    int64
	ProviderType string
	BindingID    uuid.UUID
	KeyID        string
	Ciphertext   []byte
}

// source returns the configured account id; ok is false for an unknown id or
// a default account without a provider (断开 DNS 服务商).
func (doc platformDocument) source(id uuid.UUID) (platformSource, bool) {
	if id == uuid.Nil {
		if doc.ProviderType == "" {
			return platformSource{}, false
		}
		return platformSource{ProviderType: doc.ProviderType, BindingID: doc.BindingID, KeyID: doc.KeyID,
			Ciphertext: doc.Ciphertext}, true
	}
	for _, account := range doc.Accounts {
		if account.ID == id {
			return platformSource{ID: account.ID, DisplayID: account.DisplayID, ProviderType: account.ProviderType,
				BindingID: account.BindingID, KeyID: account.KeyID, Ciphertext: account.Ciphertext}, true
		}
	}
	return platformSource{}, false
}

// sources lists the configured accounts, the default one first.
func (doc platformDocument) sources() []platformSource {
	result := make([]platformSource, 0, len(doc.Accounts)+1)
	if source, ok := doc.source(uuid.Nil); ok {
		result = append(result, source)
	}
	for _, account := range doc.Accounts {
		source, _ := doc.source(account.ID)
		result = append(result, source)
	}
	return result
}

// accountIDs is the default account and every additional one, configured or not.
func (doc platformDocument) accountIDs() []uuid.UUID {
	ids := make([]uuid.UUID, 0, len(doc.Accounts)+1)
	ids = append(ids, uuid.Nil)
	for _, account := range doc.Accounts {
		ids = append(ids, account.ID)
	}
	return ids
}

func (doc platformDocument) hasAccount(id uuid.UUID) bool {
	if id == uuid.Nil {
		return true
	}
	for _, account := range doc.Accounts {
		if account.ID == id {
			return true
		}
	}
	return false
}

// minTTL is the lowest TTL every configured account's provider accepts;
// providerType, when set, stands for the default account's provider.
func (doc platformDocument) minTTL(providerType string) int {
	lowest := PlatformMinTTL
	if providerType != "" {
		lowest = max(lowest, PlatformMinTTLFor(providerType))
	}
	for _, account := range doc.Accounts {
		lowest = max(lowest, PlatformMinTTLFor(account.ProviderType))
	}
	return lowest
}

// PlatformAccountCopyID is the tenant provider copy of a platform DNS account.
func PlatformAccountCopyID(scopeID, accountID uuid.UUID) uuid.UUID {
	if accountID == uuid.Nil {
		return PlatformProviderCopyID(scopeID)
	}
	return uuid.NewSHA1(platformCopyNamespace, []byte("provider/"+scopeID.String()+"/"+accountID.String()))
}

// platformAccountProviderName is the copy's name (unique per scope).
func platformAccountProviderName(displayID int64) string {
	if displayID == 0 {
		return platformProviderName
	}
	return fmt.Sprintf("%s-%d", platformProviderName, displayID)
}

func validPlatformAccountName(value string) bool {
	count := utf8.RuneCountInString(value)
	if value != strings.TrimSpace(value) || count < 1 || count > platformAccountNameMax {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func platformAccountView(account platformAccountV, zones int) PlatformAccount {
	identifiers := account.Identifiers
	if identifiers == nil {
		identifiers = map[string]string{}
	}
	return PlatformAccount{ID: account.ID, DisplayID: account.DisplayID, Name: account.Name,
		ProviderType: account.ProviderType, Identifiers: identifiers, SecretSaved: len(account.Ciphertext) > 0,
		Zones: zones, Revision: account.Revision, CreatedAt: account.CreatedAt, UpdatedAt: account.UpdatedAt}
}

func zonesByAccount(doc platformDocument) map[uuid.UUID]int {
	counts := map[uuid.UUID]int{}
	for _, zone := range doc.Zones {
		counts[zone.AccountID]++
	}
	return counts
}

// ListPlatformAccounts returns the additional DNS accounts in display order.
func (s *Store) ListPlatformAccounts(ctx context.Context) ([]PlatformAccount, error) {
	_, doc, err := loadPlatformDocument(ctx, s.pool, false)
	if err != nil {
		return nil, err
	}
	counts := zonesByAccount(doc)
	result := make([]PlatformAccount, 0, len(doc.Accounts))
	for _, account := range doc.Accounts {
		result = append(result, platformAccountView(account, counts[account.ID]))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].DisplayID < result[j].DisplayID })
	return result, nil
}

func (s *Store) SavePlatformAccount(ctx context.Context, actor Actor, request PlatformAccountRequest,
	credentials *platformCredentialWrite, digest [32]byte) (PlatformAccount, error) {
	create := request.ID == uuid.Nil
	operation := "dns.platform.account.update"
	if create {
		operation = "dns.platform.account.create"
	}
	var result PlatformAccount
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		replay, err := reserveWrite(ctx, tx, actor, actor.ScopeID, operation, request.IdempotencyKey, digest)
		if err != nil {
			return err
		}
		if replay != nil {
			return json.Unmarshal(replay, &result)
		}
		scopeID, doc, err := loadPlatformDocument(ctx, tx, true)
		if err != nil {
			return err
		}
		index := -1
		for position, account := range doc.Accounts {
			if account.ID == request.ID && !create {
				index = position
			} else if account.Name == request.Name {
				return invalidField("name", fielderr.Duplicate)
			}
		}
		now := time.Now().UTC()
		var account platformAccountV
		switch {
		case create:
			if credentials == nil {
				return invalidField("credentials", fielderr.Required)
			}
			id, err := uuid.NewV7()
			if err != nil {
				return err
			}
			doc.NextAccountID++
			account = platformAccountV{ID: id, DisplayID: doc.NextAccountID, CreatedAt: now}
		case index < 0:
			return ErrNotFound
		default:
			account = doc.Accounts[index]
			if account.Revision != request.ExpectedRevision {
				return ErrRevisionConflict
			}
			if credentials == nil && account.ProviderType != request.ProviderType {
				return invalidField("credentials", fielderr.Required)
			}
		}
		account.Name, account.ProviderType, account.Revision, account.UpdatedAt = request.Name, request.ProviderType,
			account.Revision+1, now
		if credentials != nil {
			account.Identifiers = credentials.identifiers
			account.BindingID, account.KeyID, account.Ciphertext = credentials.bindingID, credentials.keyID, credentials.ciphertext
		}
		if create {
			doc.Accounts = append(doc.Accounts, account)
		} else {
			doc.Accounts[index] = account
		}
		if doc.TTL < doc.minTTL(doc.ProviderType) {
			// The shared record TTL is below what this provider accepts.
			return invalidField("provider_type", fielderr.OutOfRange)
		}
		doc.Revision, doc.UpdatedAt = doc.Revision+1, &now
		if err := savePlatformDocument(ctx, tx, scopeID, doc); err != nil {
			return err
		}
		result = platformAccountView(account, zonesByAccount(doc)[account.ID])
		if err := s.appendAudit(ctx, tx, actor, actor.ScopeID, request.RequestID, operation,
			"dns_platform_account", account.ID, map[string]any{"name": account.Name, "provider_type": account.ProviderType,
				"credentials_replaced": credentials != nil, "version": account.Revision}); err != nil {
			return err
		}
		return completeWrite(ctx, tx, actor, operation, request.IdempotencyKey, account.ID, result)
	})
	return result, err
}

// DeletePlatformAccount removes an additional DNS account no CNAME domain uses;
// its tenant copies are disabled by the synchronisation that follows.
func (s *Store) DeletePlatformAccount(ctx context.Context, actor Actor, request PlatformAccountRequest, digest [32]byte) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		replay, err := reserveWrite(ctx, tx, actor, actor.ScopeID, "dns.platform.account.delete", request.IdempotencyKey, digest)
		if err != nil || replay != nil {
			return err
		}
		scopeID, doc, err := loadPlatformDocument(ctx, tx, true)
		if err != nil {
			return err
		}
		index := -1
		for position, account := range doc.Accounts {
			if account.ID == request.ID {
				index = position
			}
		}
		if index < 0 {
			return ErrNotFound
		}
		account := doc.Accounts[index]
		if account.Revision != request.ExpectedRevision {
			return ErrRevisionConflict
		}
		if zonesByAccount(doc)[account.ID] > 0 {
			return ErrPlatformAccountInUse
		}
		now := time.Now().UTC()
		doc.Accounts = append(doc.Accounts[:index], doc.Accounts[index+1:]...)
		doc.Revision, doc.UpdatedAt = doc.Revision+1, &now
		if err := savePlatformDocument(ctx, tx, scopeID, doc); err != nil {
			return err
		}
		if err := s.appendAudit(ctx, tx, actor, actor.ScopeID, request.RequestID, "dns.platform.account.delete",
			"dns_platform_account", account.ID, map[string]any{"name": account.Name, "provider_type": account.ProviderType}); err != nil {
			return err
		}
		return completeWrite(ctx, tx, actor, "dns.platform.account.delete", request.IdempotencyKey, account.ID,
			map[string]string{"id": account.ID.String()})
	})
}

func (s *Service) ListPlatformAccounts(ctx context.Context, actor Actor) ([]PlatformAccount, error) {
	if !platformActor(actor) {
		return nil, ErrPlatformOnly
	}
	return s.store.ListPlatformAccounts(ctx)
}

// SavePlatformAccount creates (request.ID uuid.Nil) or updates an additional
// DNS account. New credentials are verified against the provider first, as
// for the default account; the tenant copies are synchronised afterwards.
func (s *Service) SavePlatformAccount(ctx context.Context, actor Actor, request PlatformAccountRequest) (PlatformAccount, error) {
	if !platformActor(actor) {
		return PlatformAccount{}, ErrPlatformOnly
	}
	request.ProviderType = strings.ToLower(strings.TrimSpace(request.ProviderType))
	if !validMetadata(request.IdempotencyKey, request.RequestID) || request.ID != uuid.Nil && request.ExpectedRevision < 1 {
		return PlatformAccount{}, ErrInvalidInput
	}
	if !validPlatformAccountName(request.Name) {
		return PlatformAccount{}, invalidField("name", fielderr.Invalid)
	}
	if !supportedProvider(request.ProviderType) {
		return PlatformAccount{}, invalidField("provider_type", fielderr.Invalid)
	}
	write, credentialDigest, cleanup, err := s.platformCredentialWrite(ctx, request.ProviderType, request.Credentials)
	if err != nil {
		return PlatformAccount{}, err
	}
	defer cleanup()
	digest, err := digestRequest(struct {
		ID               uuid.UUID `json:"id"`
		Name             string    `json:"name"`
		ProviderType     string    `json:"provider_type"`
		CredentialDigest [32]byte  `json:"credential_digest"`
		Revision         int64     `json:"revision"`
	}{request.ID, request.Name, request.ProviderType, credentialDigest, request.ExpectedRevision})
	if err != nil {
		return PlatformAccount{}, err
	}
	result, err := s.store.SavePlatformAccount(ctx, actor, request, write, digest)
	if err != nil {
		return PlatformAccount{}, err
	}
	_, _ = s.SyncPlatformTenants(ctx)
	return result, nil
}

func (s *Service) DeletePlatformAccount(ctx context.Context, actor Actor, request PlatformAccountRequest) error {
	if !platformActor(actor) {
		return ErrPlatformOnly
	}
	if request.ID == uuid.Nil || request.ExpectedRevision < 1 || !validMetadata(request.IdempotencyKey, request.RequestID) {
		return ErrInvalidInput
	}
	digest, _ := digestRequest(struct {
		ID       uuid.UUID `json:"id"`
		Revision int64     `json:"revision"`
	}{request.ID, request.ExpectedRevision})
	if err := s.store.DeletePlatformAccount(ctx, actor, request, digest); err != nil {
		return err
	}
	_, _ = s.SyncPlatformTenants(ctx)
	return nil
}

// TestPlatformAccount is 连接测试 for an additional account: the entered (or,
// without credentials, the saved) credentials are verified and the CNAME
// domains of the account are checked against its domain list.
func (s *Service) TestPlatformAccount(ctx context.Context, actor Actor, accountID uuid.UUID, providerType string,
	credentials map[string]string) (PlatformConnection, error) {
	if !platformActor(actor) {
		return PlatformConnection{}, ErrPlatformOnly
	}
	if accountID == uuid.Nil {
		return PlatformConnection{}, ErrInvalidInput
	}
	return s.testPlatformSource(ctx, accountID, providerType, credentials)
}

// platformCredentialWrite normalises, verifies and encrypts entered
// credentials; nil credentials return a nil write. cleanup clears the buffers.
func (s *Service) platformCredentialWrite(ctx context.Context, providerType string,
	credentials map[string]string) (*platformCredentialWrite, [32]byte, func(), error) {
	var digest [32]byte
	if credentials == nil {
		return nil, digest, func() {}, nil
	}
	credentialJSON, err := normalizeProviderCredentials(providerType, credentials)
	if err != nil {
		return nil, digest, func() {}, invalidField("credentials", fielderr.Invalid)
	}
	cleanup := func() { clear(credentialJSON) }
	if err := s.verifyPlatformCredentials(ctx, providerType, credentials); err != nil {
		cleanup()
		return nil, digest, func() {}, err
	}
	boundCipher, ok := s.cipher.(BoundCredentialCipher)
	if !ok {
		cleanup()
		return nil, digest, func() {}, ErrCredentialUnavailable
	}
	bindingID, err := uuid.NewV7()
	if err != nil {
		cleanup()
		return nil, digest, func() {}, err
	}
	keyID, ciphertext, err := boundCipher.EncryptCredential(platformBinding(bindingID), credentialJSON)
	if err != nil {
		cleanup()
		return nil, digest, func() {}, ErrCredentialUnavailable
	}
	identifiers := map[string]string{}
	for _, field := range identifierFields[providerType] {
		identifiers[field] = credentials[field]
	}
	digest = s.cipher.IdempotencyDigest(credentialJSON)
	return &platformCredentialWrite{bindingID: bindingID, keyID: keyID, ciphertext: ciphertext, identifiers: identifiers},
		digest, func() { clear(credentialJSON); clear(ciphertext) }, nil
}

// PlatformAccountCredentials decrypts one DNS account's credentials
// (uuid.Nil = the default account). The caller clears the returned map.
func (s *Service) PlatformAccountCredentials(ctx context.Context, accountID uuid.UUID) (string, map[string]string, error) {
	if s == nil || s.store == nil || ctx == nil {
		return "", nil, ErrInvalidInput
	}
	_, doc, err := loadPlatformDocument(ctx, s.store.pool, false)
	if err != nil {
		return "", nil, err
	}
	source, ok := doc.source(accountID)
	if !ok {
		return "", nil, ErrPlatformNotConfigured
	}
	boundCipher, ok := s.cipher.(BoundCredentialCipher)
	if !ok {
		return "", nil, ErrCredentialUnavailable
	}
	plaintext, err := boundCipher.DecryptCredential(platformBinding(source.BindingID), source.KeyID, source.Ciphertext)
	if err != nil {
		return "", nil, ErrCredentialUnavailable
	}
	defer clear(plaintext)
	credentials := map[string]string{}
	if err := json.Unmarshal(plaintext, &credentials); err != nil {
		return "", nil, ErrCredentialUnavailable
	}
	return source.ProviderType, credentials, nil
}

// PlatformZoneAccounts maps each platform CNAME domain to its DNS account
// (uuid.Nil = the default account).
func (s *Service) PlatformZoneAccounts(ctx context.Context) (map[uuid.UUID]uuid.UUID, error) {
	if s == nil || s.store == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	_, doc, err := loadPlatformDocument(ctx, s.store.pool, false)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]uuid.UUID, len(doc.Zones))
	for _, zone := range doc.Zones {
		result[zone.ID] = zone.AccountID
	}
	return result, nil
}

// PlatformAccountIDs lists every DNS account id, configured or not (uuid.Nil first).
func (s *Service) PlatformAccountIDs(ctx context.Context) ([]uuid.UUID, error) {
	if s == nil || s.store == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	_, doc, err := loadPlatformDocument(ctx, s.store.pool, false)
	if err != nil {
		return nil, err
	}
	return doc.accountIDs(), nil
}
