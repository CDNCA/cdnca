import { ApiError } from '../../api/auth'
import type { ObjectStorageProvider, OriginObjectStorage } from '../../api/sites'
import i18n from '../../i18n'
import '../../i18n/siteOriginForwarding'

// 对象存储源站 (FL1): the checks a bucket draft passes before it is saved,
// and the text of a field the server refused.

export const objectStorageProviders: ObjectStorageProvider[] = ['aliyun_oss', 'tencent_cos', 'aws_s3', 's3_compatible']

export type ObjectStorageField = 'provider' | 'region' | 'bucket' | 'endpoint' | 'access_key_id' | 'secret_access_key'
// The server's reasons (error.details.reason of object_storage_invalid).
export interface ObjectStorageProblem {
  field: ObjectStorageField
  reason: string
}

const fieldOrder: ObjectStorageField[] = ['provider', 'region', 'bucket', 'endpoint', 'access_key_id', 'secret_access_key']
const bucketPattern = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/
const regionPattern = /^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/
const secretPattern = /^[\x21-\x7e]{1,512}$/
const domainPattern = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

function checked(field: ObjectStorageField, value: string, pattern: RegExp): ObjectStorageProblem | null {
  if (!value) return { field, reason: 'required' }
  return pattern.test(value) ? null : { field, reason: 'invalid' }
}

// objectStorageProblems mirrors the server's checks (applyObjectStorage) in
// field order: a draft with any is not sent. A private bucket with a stored
// key needs no key now.
export function objectStorageProblems(storage: OriginObjectStorage | null | undefined): ObjectStorageProblem[] {
  if (!storage) return [{ field: 'bucket', reason: 'required' }]
  const problems: (ObjectStorageProblem | null)[] = [
    objectStorageProviders.includes(storage.provider) ? null : { field: 'provider', reason: 'required' },
    checked('region', storage.region.trim().toLowerCase(), regionPattern),
    checked('bucket', storage.bucket.trim().toLowerCase(), bucketPattern),
  ]
  if (storage.provider === 's3_compatible') {
    problems.push(checked('endpoint', (storage.endpoint ?? '').trim().toLowerCase().replace(/\.$/, ''), domainPattern))
  }
  const id = storage.access_key_id ?? ''
  const secret = storage.secret_access_key ?? ''
  if (storage.private && (id || secret || !storage.credential_set)) {
    problems.push(checked('access_key_id', id, secretPattern), checked('secret_access_key', secret, secretPattern))
  }
  return problems.filter((problem): problem is ObjectStorageProblem => problem !== null)
}

// objectStorageFieldOf reads object_storage.<field> of a refusal.
export function objectStorageFieldOf(path: string | undefined): ObjectStorageField | null {
  const field = path?.startsWith('object_storage.') ? path.slice('object_storage.'.length) : ''
  return (fieldOrder as string[]).includes(field) ? field as ObjectStorageField : null
}

// objectStorageRefusal is the field a site write was refused for:
// object_storage_invalid names it, a private bucket without a key is its key.
export function objectStorageRefusal(error: unknown): ObjectStorageProblem | null {
  if (!(error instanceof ApiError)) return null
  if (error.code === 'object_storage_credentials_required') return { field: 'access_key_id', reason: 'required' }
  const field = error.code === 'object_storage_invalid' ? objectStorageFieldOf(error.field) : null
  return field ? { field, reason: error.reason ?? 'invalid' } : null
}

// objectStorageProblemText: what to fix, by field and reason.
export function objectStorageProblemText(problem: ObjectStorageProblem): string {
  return i18n.t(`siteOriginForwarding:objectStorage.errors.${problem.field}.${problem.reason}`, {
    defaultValue: i18n.t('siteOriginForwarding:objectStorage.errors.fallback', {
      field: i18n.t(`siteOriginForwarding:objectStorage.fieldNames.${problem.field}`),
    }),
  })
}
