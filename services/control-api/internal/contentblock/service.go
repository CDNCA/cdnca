package contentblock

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

type Service struct{ store *Store }

func NewService(store *Store) *Service { return &Service{store: store} }

func (s *Service) List(ctx context.Context, actor Actor, filter ListFilter) (ListResult, error) {
	if !validActor(actor) || (filter.Status != "" && filter.Status != StatusActive && filter.Status != StatusLifted) ||
		(filter.SiteID != nil && *filter.SiteID == uuid.Nil) || filter.Offset < 0 || utf8.RuneCountInString(filter.Query) > 256 {
		return ListResult{}, ErrInvalidInput
	}
	if filter.Global && !actor.platform() {
		return ListResult{}, ErrPermissionDenied
	}
	if filter.Limit <= 0 || filter.Limit > MaxListLimit {
		filter.Limit = 50
	}
	return s.store.List(ctx, actor, filter)
}

// Create adds one item.
func (s *Service) Create(ctx context.Context, actor Actor, input Input, request Request) (Item, error) {
	if !validActor(actor) {
		return Item{}, ErrInvalidInput
	}
	value, err := normalize(input)
	if err != nil {
		return Item{}, err
	}
	result, err := s.store.Create(ctx, actor, []normalized{value}, nil, []int{1}, request, true)
	if err != nil {
		return Item{}, err
	}
	return result.Created[0], nil
}

// Import adds up to MaxImportItems items; invalid, duplicate or refused
// ones are reported by index and the rest created.
func (s *Service) Import(ctx context.Context, actor Actor, inputs []Input, request Request) (ImportResult, error) {
	if !validActor(actor) || len(inputs) == 0 || len(inputs) > MaxImportItems {
		return ImportResult{}, ErrInvalidInput
	}
	values := make([]normalized, 0, len(inputs))
	indexes := make([]int, 0, len(inputs))
	refused := []ImportError{}
	seen := map[string]bool{}
	for index, input := range inputs {
		value, err := normalize(input)
		if err != nil {
			refused = append(refused, ImportError{Index: index + 1, Code: ErrorCode(err)})
			continue
		}
		site := ""
		if value.siteID != nil {
			site = value.siteID.String()
		}
		key := strings.Join([]string{site, value.match, value.host, value.path, value.resourceType}, "\x00")
		if seen[key] {
			refused = append(refused, ImportError{Index: index + 1, Code: ErrorCode(ErrConflict)})
			continue
		}
		seen[key] = true
		values = append(values, value)
		indexes = append(indexes, index+1)
	}
	if len(values) == 0 {
		return ImportResult{Created: []Item{}, Refused: refused}, nil
	}
	return s.store.Create(ctx, actor, values, refused, indexes, request, false)
}

// Lift ends an active item (kept for the record).
func (s *Service) Lift(ctx context.Context, actor Actor, id uuid.UUID, reason string, request Request) (Item, error) {
	reason = strings.TrimSpace(reason)
	if !validActor(actor) || id == uuid.Nil || utf8.RuneCountInString(reason) > MaxReasonRunes || !utf8.ValidString(reason) {
		return Item{}, ErrInvalidInput
	}
	return s.store.Change(ctx, actor, id, true, reason, request)
}

// Delete removes an item.
func (s *Service) Delete(ctx context.Context, actor Actor, id uuid.UUID, request Request) (Item, error) {
	if !validActor(actor) || id == uuid.Nil {
		return Item{}, ErrInvalidInput
	}
	return s.store.Change(ctx, actor, id, false, "", request)
}
