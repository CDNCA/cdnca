import { useEffect, useState } from 'react'
import { Form, InputNumber, Space, Switch } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'

import type { NodeSchedulingScope } from '../../api/nodeScheduling'
import { peerCacheApi, peerCacheDefaults, type PeerCacheSettings } from '../../api/peerCache'

// 线路组编辑弹窗里的「节点共享缓存」设置块（ADR 0035）。它有自己的接口，
// 开关与连接超时改动即保存，不随线路组快照一起提交。
export default function LineGroupPeerCacheField({ groupID, scope, accessToken, canManage }: {
  groupID: string
  scope: NodeSchedulingScope
  accessToken: (permission: 'read' | 'manage') => string | null
  canManage: boolean
}) {
  const { t } = useTranslation('nodeScheduling')
  const queryClient = useQueryClient()
  const queryKey = ['peer-cache', groupID, scope.kind === 'platform' ? scope.targetScopeId : ''] as const
  const query = useQuery({
    queryKey,
    queryFn: () => {
      const token = accessToken('read')
      if (!token) throw new Error('session changed')
      return peerCacheApi.get(token, scope, groupID)
    },
    retry: false,
    refetchOnWindowFocus: false,
  })
  const current = query.data ?? peerCacheDefaults
  const [timeout, setTimeoutValue] = useState<number | null>(current.connect_timeout_ms)
  useEffect(() => setTimeoutValue(current.connect_timeout_ms), [current.connect_timeout_ms])

  const mutation = useMutation({
    mutationFn: (settings: PeerCacheSettings) => {
      const token = accessToken('manage')
      if (!token) throw new Error('session changed')
      return peerCacheApi.put(token, scope, groupID, settings)
    },
    onSuccess: (saved) => queryClient.setQueryData(queryKey, saved),
    retry: false,
  })
  const disabled = !canManage || query.isLoading || query.isError || mutation.isPending
  const save = (patch: Partial<PeerCacheSettings>) => mutation.mutate({ ...current, ...patch })
  const error = query.isError ? t('peerCache.loadFailed') : mutation.isError ? t('peerCache.saveFailed') : undefined

  return (
    <Form.Item
      label={t('peerCache.label')}
      extra={t('peerCache.help')}
      validateStatus={error ? 'error' : undefined}
      help={error}
    >
      <Space size={12} wrap>
        <Switch
          aria-label={t('peerCache.label')}
          checked={current.enabled}
          loading={query.isLoading || mutation.isPending}
          disabled={disabled}
          onChange={(enabled) => save({ enabled })}
        />
        {current.enabled ? (
          <InputNumber
            aria-label={t('peerCache.connectTimeout')}
            addonBefore={t('peerCache.connectTimeout')}
            addonAfter={t('peerCache.milliseconds')}
            controls={false}
            precision={0}
            value={timeout}
            disabled={disabled}
            onChange={(value) => setTimeoutValue(typeof value === 'number' ? value : null)}
            onBlur={() => {
              if (timeout !== null && timeout !== current.connect_timeout_ms) save({ connect_timeout_ms: timeout })
            }}
            style={{ width: 220 }}
          />
        ) : null}
      </Space>
    </Form.Item>
  )
}
