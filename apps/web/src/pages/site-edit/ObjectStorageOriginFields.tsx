import { Input, Select, Switch } from 'antd'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import type { ObjectStorageProvider, OriginObjectStorage } from '../../api/sites'
import '../../i18n/siteOriginForwarding'
import {
  objectStorageProblems, objectStorageProblemText, objectStorageProviders, type ObjectStorageField, type ObjectStorageProblem,
} from './objectStorageProblems'
import { FormRow } from './SiteEditFields'

export function defaultObjectStorage(): OriginObjectStorage {
  return { provider: 'aliyun_oss', region: '', bucket: '', private: false }
}

// objectStorageDomain mirrors the server (site/origin_object_storage.go): the
// bucket's virtual-hosted domain the edge connects to on HTTPS 443.
export function objectStorageDomain(storage: OriginObjectStorage): string {
  const bucket = storage.bucket.trim().toLowerCase()
  const region = storage.region.trim().toLowerCase()
  if (!bucket || (storage.provider !== 's3_compatible' && !region)) return ''
  switch (storage.provider) {
    case 'aliyun_oss': return `${bucket}.oss-${region}.aliyuncs.com`
    case 'tencent_cos': return `${bucket}.cos.${region}.myqcloud.com`
    case 'aws_s3': return `${bucket}.s3.${region}.amazonaws.com`
    default: return storage.endpoint?.trim() ? `${bucket}.${storage.endpoint.trim().toLowerCase()}` : ''
  }
}

interface Props {
  value: OriginObjectStorage
  readOnly?: boolean
  // A field the server refused (object_storage_invalid details).
  refused?: ObjectStorageProblem | null
  onChange: (value: OriginObjectStorage) => void
}

// ObjectStorageOriginFields: 源站类型「对象存储」 — provider, region, bucket
// (and the endpoint of an S3 compatible service), private bucket keys. A
// field's problem shows once the field was left (or the server refused it);
// until every field is right the form says what is left and nothing is saved.
export default function ObjectStorageOriginFields({ value, readOnly = false, refused, onChange }: Props) {
  const { t } = useTranslation('siteOriginForwarding')
  const [left, setLeft] = useState<Partial<Record<ObjectStorageField, boolean>>>({})
  const update = (changes: Partial<OriginObjectStorage>) => onChange({ ...value, ...changes })
  const domain = objectStorageDomain(value)
  const keyPlaceholder = value.credential_set ? t('objectStorage.keyStored') : undefined
  const problems = objectStorageProblems(value)
  const problemOf = (field: ObjectStorageField): ObjectStorageProblem | null =>
    (left[field] ? problems.find((problem) => problem.field === field) : undefined) ??
    (refused?.field === field ? refused : null)
  const leave = (field: ObjectStorageField) => () => setLeft((current) => current[field] ? current : { ...current, [field]: true })
  const fieldProps = (field: ObjectStorageField) => {
    const problem = problemOf(field)
    return { status: problem ? 'error' as const : undefined, onBlur: leave(field), 'aria-invalid': problem ? true : undefined }
  }
  const problemHelp = (field: ObjectStorageField) => {
    const problem = problemOf(field)
    return problem ? <span className="site-field-error" role="alert">{objectStorageProblemText(problem)}</span> : undefined
  }
  const missing = [...new Set(problems.map((problem) => problem.field))]
  return (
    <div className="site-origin-object-storage">
      <div className="site-form-inline-row">
        <FormRow label={t('objectStorage.provider')} help={problemHelp('provider')}>
          <Select aria-label={t('objectStorage.provider')} disabled={readOnly} value={value.provider}
            status={problemOf('provider') ? 'error' : undefined}
            options={objectStorageProviders.map((provider) => ({ value: provider, label: t(`objectStorage.providers.${provider}`) }))}
            onChange={(provider: ObjectStorageProvider) => update({ provider, endpoint: provider === 's3_compatible' ? value.endpoint : '' })} />
        </FormRow>
        <FormRow label={t('objectStorage.region')} tip={t(`objectStorage.regionHelp.${value.provider}`)} help={problemHelp('region')}>
          <Input aria-label={t('objectStorage.region')} disabled={readOnly} value={value.region} {...fieldProps('region')}
            placeholder={t(`objectStorage.regionPlaceholder.${value.provider}`)} onChange={(event) => update({ region: event.target.value })} />
        </FormRow>
      </div>
      <div className="site-form-inline-row">
        <FormRow label={t('objectStorage.bucket')} tip={value.provider === 'tencent_cos' ? t('objectStorage.bucketHelpCOS') : undefined}
          help={problemHelp('bucket')}>
          <Input aria-label={t('objectStorage.bucket')} disabled={readOnly} value={value.bucket} {...fieldProps('bucket')}
            placeholder={value.provider === 'tencent_cos' ? 'examplebucket-1250000000' : 'examplebucket'}
            onChange={(event) => update({ bucket: event.target.value })} />
        </FormRow>
        {value.provider === 's3_compatible' ? (
          <FormRow label={t('objectStorage.endpoint')} tip={t('objectStorage.endpointHelp')} help={problemHelp('endpoint')}>
            <Input aria-label={t('objectStorage.endpoint')} disabled={readOnly} value={value.endpoint ?? ''} placeholder="s3.example.com"
              {...fieldProps('endpoint')} onChange={(event) => update({ endpoint: event.target.value })} />
          </FormRow>
        ) : null}
      </div>
      {domain ? <p className="site-form-row-help">{t('objectStorage.domain', { domain })}</p> : null}
      <FormRow label={t('objectStorage.private')} tip={t('objectStorage.privateHelp')}>
        <Switch aria-label={t('objectStorage.private')} disabled={readOnly} checked={value.private}
          onChange={(isPrivate) => update(isPrivate ? { private: true } : { private: false, access_key_id: '', secret_access_key: '' })} />
      </FormRow>
      {value.private ? (
        <div className="site-form-inline-row">
          <FormRow label={t('objectStorage.accessKeyID')} help={problemHelp('access_key_id')}>
            <Input aria-label={t('objectStorage.accessKeyID')} disabled={readOnly} autoComplete="off" value={value.access_key_id ?? ''}
              {...fieldProps('access_key_id')} placeholder={keyPlaceholder} onChange={(event) => update({ access_key_id: event.target.value })} />
          </FormRow>
          <FormRow label={t('objectStorage.secretAccessKey')} help={problemHelp('secret_access_key')}>
            <Input.Password aria-label={t('objectStorage.secretAccessKey')} disabled={readOnly} autoComplete="new-password"
              value={value.secret_access_key ?? ''} placeholder={keyPlaceholder} {...fieldProps('secret_access_key')}
              onChange={(event) => update({ secret_access_key: event.target.value })} />
          </FormRow>
        </div>
      ) : null}
      {missing.length > 0 && !readOnly ? (
        <p className="site-form-row-help" data-testid="object-storage-pending">
          {t('objectStorage.pending', { fields: missing.map((field) => t(`objectStorage.fieldNames.${field}`)).join(t('objectStorage.fieldSeparator')) })}
        </p>
      ) : null}
    </div>
  )
}
