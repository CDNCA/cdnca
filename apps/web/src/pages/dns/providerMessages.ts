import type { TFunction } from 'i18next'
import type { ApiError } from '../../api/auth'
import { creatableDNSProviderTypes, type CreatableDNSProviderType } from '../../api/dns'
import { localizedUnknownApiError } from '../../i18n/apiError'

const providerTypes = new Set<string>(creatableDNSProviderTypes)
const knownCodes = new Set([
  'validation_error', 'permission_denied', 'dns_resource_not_found', 'dns_resource_conflict',
  'version_conflict', 'idempotency_conflict', 'credential_encryption_unavailable',
  'provider_verification_unsupported', 'provider_disabled', 'provider_credentials_invalid',
  'provider_token_inactive', 'provider_credentials_rejected', 'provider_verification_rate_limited',
  'provider_verification_unavailable', 'provider_verification_invalid_response', 'provider_verification_timeout',
  'provider_proxy_unavailable', 'dns_provider_platform_managed', 'dns_provider_reauthorization_required', 'dns_provider_in_use',
])
const fallbackCodes: Record<number, string> = {
  403: 'permission_denied', 404: 'dns_resource_not_found', 409: 'dns_resource_conflict',
  412: 'version_conflict', 422: 'validation_error',
}

export function isCreatableProviderType(value: string): value is CreatableDNSProviderType {
  return providerTypes.has(value)
}

export function providerLabel(value: string, t: TFunction<'dnsProviders'>): string {
  if (isCreatableProviderType(value) || value === 'dnsdun') return t(`providers.${value}`)
  return t('providers.unknown', { type: value })
}

export function errorMessage(error: ApiError, t: TFunction<'dnsProviders'>): string {
  const code = knownCodes.has(error.code) ? error.code : fallbackCodes[error.status]
  return code ? t(`errors.${code}`) : localizedUnknownApiError(error, t('errors.request_failed'))
}
