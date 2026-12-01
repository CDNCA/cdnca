// controlErrorBody: a market test body as control-api answers it (marketsubscribehttp
// writeMarketError): an error status with the market's {"error":"<code>",...fields}
// becomes the ErrorEnvelope, keeping the code and request_id, the fields as details.
export function controlErrorBody(body: unknown, status: number): unknown {
  if (status < 400 || !body || typeof body !== 'object' || Array.isArray(body)) return body
  const { error, request_id: requestId, ...details } = body as Record<string, unknown>
  if (typeof error !== 'string') return body
  return { error: { code: error, message: 'refused', request_id: typeof requestId === 'string' ? requestId : 'req-test',
    ...(Object.keys(details).length > 0 ? { details } : {}) } }
}
