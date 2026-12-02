package edgepublish

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/cdnca/cdnca/libs/edgeconfig/siteobject"
	agentv1 "github.com/cdnca/cdnca/proto/gen/go/agent/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Node storage (NODE_STORAGE v1, fix-nodesettings): the cache directory,
// cache limit and log directory of a node's 节点设置 (nodes.
// management_settings) ride in its key documents
// (siteobject.KeyDocument.NodeStorage) to an Agent declaring the
// capability. A change republishes every tenant scope
// (edgeautopublish.NodeNetworksWatcher, trigger node_storage).

const nodeStorageSelect = `SELECT id, COALESCE(management_settings->>'cache_directory',''),
	COALESCE((management_settings->>'cache_limit_gb')::bigint,0), COALESCE(management_settings->>'log_directory',''),
	COALESCE(management_settings->'cache_directories','[]'::jsonb)
	FROM nodes`

// scanNodeStorage reads a node's storage: two or more cache directories
// (management_settings.cache_directories, 709) go as the list, otherwise the
// single fields as before.
func scanNodeStorage(rows pgx.Rows) (uuid.UUID, siteobject.NodeStorage, error) {
	var nodeID uuid.UUID
	var storage siteobject.NodeStorage
	var limitGB int64
	var directoriesJSON []byte
	if err := rows.Scan(&nodeID, &storage.CacheDirectory, &limitGB, &storage.LogDirectory, &directoriesJSON); err != nil {
		return uuid.Nil, siteobject.NodeStorage{}, err
	}
	if limitGB < 0 || limitGB > siteobject.NodeStorageMaxCacheBytes>>30 {
		limitGB = 0
	}
	storage.CacheMaxBytes = limitGB << 30
	var directories []struct {
		Path    string `json:"path"`
		LimitGB int64  `json:"limit_gb"`
	}
	if json.Unmarshal(directoriesJSON, &directories) == nil && len(directories) > 1 {
		storage.CacheDirectory, storage.CacheMaxBytes = "", 0
		for _, entry := range directories {
			if entry.LimitGB < 0 || entry.LimitGB > siteobject.NodeStorageMaxCacheBytes>>30 {
				entry.LimitGB = 0
			}
			storage.CacheDirectories = append(storage.CacheDirectories,
				siteobject.NodeCacheDirectory{Directory: entry.Path, MaxBytes: entry.LimitGB << 30})
		}
	}
	return nodeID, storage, nil
}

// loadNodeStorage maps each node to its set storage; a node with none set,
// or with settings that are not valid (stored before this check), is absent.
func loadNodeStorage(ctx context.Context, tx pgx.Tx, nodeIDs []uuid.UUID) (map[uuid.UUID]siteobject.NodeStorage, error) {
	rows, err := tx.Query(ctx, nodeStorageSelect+` WHERE id=ANY($1::uuid[])`, nodeIDs)
	if err != nil {
		return nil, fmt.Errorf("%w: load node storage", ErrPersistence)
	}
	defer rows.Close()
	result := make(map[uuid.UUID]siteobject.NodeStorage, len(nodeIDs))
	for rows.Next() {
		nodeID, storage, err := scanNodeStorage(rows)
		if err != nil {
			return nil, fmt.Errorf("%w: scan node storage", ErrPersistence)
		}
		if !storage.IsZero() && storage.Validate() {
			result[nodeID] = storage
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate node storage", ErrPersistence)
	}
	return result, nil
}

// nodeStorageFor is the storage a node's key document carries: only for an
// Agent declaring NODE_STORAGE and only when some setting is set. An Agent
// without NODE_MULTI_CACHE_DIRECTORY gets the first cache directory of a
// list as the single directory (older Agents decode the document strictly).
func nodeStorageFor(advertised []*agentv1.Capability, storage siteobject.NodeStorage, set bool) *siteobject.NodeStorage {
	if !set || !advertises(advertised, agentv1.CapabilityName_CAPABILITY_NAME_NODE_STORAGE, siteobject.NodeStorageAPIVersion) {
		return nil
	}
	if len(storage.CacheDirectories) > 0 && !advertises(advertised,
		agentv1.CapabilityName_CAPABILITY_NAME_NODE_MULTI_CACHE_DIRECTORY, siteobject.MultiCacheDirectoryAPIVersion) {
		first := storage.CacheDirectories[0]
		storage.CacheDirectory, storage.CacheMaxBytes, storage.CacheDirectories = first.Directory, first.MaxBytes, nil
	}
	return &storage
}

func advertises(advertised []*agentv1.Capability, name agentv1.CapabilityName, version uint32) bool {
	for _, capability := range advertised {
		if capability.GetName() == name && capability.GetApiVersion() >= version {
			return true
		}
	}
	return false
}

// loadNodeFactsAt is the database clock in Unix microseconds, read before a
// publication reads the node facts its key documents carry.
func loadNodeFactsAt(ctx context.Context, tx pgx.Tx) (int64, error) {
	var at int64
	if err := tx.QueryRow(ctx, `SELECT (extract(epoch FROM clock_timestamp())*1000000)::bigint`).Scan(&at); err != nil || at < 1 {
		return 0, fmt.Errorf("%w: read node facts time", ErrPersistence)
	}
	return at, nil
}

// nodeFactsAtFor is the key document's NodeFactsAt: only for an Agent
// declaring NODE_STORAGE v2 (an older one refuses the unknown field).
func nodeFactsAtFor(advertised []*agentv1.Capability, at int64) int64 {
	for _, capability := range advertised {
		if capability.GetName() == agentv1.CapabilityName_CAPABILITY_NAME_NODE_STORAGE &&
			capability.GetApiVersion() >= siteobject.NodeStorageNodeFactsAPIVersion {
			return at
		}
	}
	return 0
}

// NodeStorageDigestTx digests every live node's storage settings, in node
// order: the watcher republishes when it moves.
func NodeStorageDigestTx(ctx context.Context, tx pgx.Tx) ([]byte, error) {
	if ctx == nil || tx == nil {
		return nil, ErrInvalidInput
	}
	rows, err := tx.Query(ctx, nodeStorageSelect+` WHERE admin_state<>'retired' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("%w: load node storage", ErrPersistence)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		nodeID, storage, err := scanNodeStorage(rows)
		if err != nil {
			return nil, fmt.Errorf("%w: scan node storage", ErrPersistence)
		}
		if storage.IsZero() || !storage.Validate() {
			continue
		}
		line := nodeID.String() + "\x00" + storage.CacheDirectory + "\x00" +
			strconv.FormatInt(storage.CacheMaxBytes, 10) + "\x00" + storage.LogDirectory
		for _, entry := range storage.CacheDirectories { // none: the line as before 709
			line += "\x00" + entry.Directory + "\x00" + strconv.FormatInt(entry.MaxBytes, 10)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate node storage", ErrPersistence)
	}
	digest := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return digest[:], nil
}
