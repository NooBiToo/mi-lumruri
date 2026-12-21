import { expect, it } from 'vitest'
import type { DnsProxyStatus } from './api'
import { dnsError, dnsStatus } from './dnsStatus'
import { dateTag } from './i18n'

const status: DnsProxyStatus = {
  at: 1800000001, upstream: 'doh https://dns.google/dns-query', queries: 41154, upstream_ok: 41119,
  fallback: 35, failed: 0, last_ok: 1800000000, last_error: 'Resource temporarily unavailable (os error 11)',
}

it('сбой с последующим восстановлением остаётся в истории с локальным временем', () => {
  const at = 1799999999
  const result = dnsStatus({ ...status, last_error_at: at, hour_errors: 0, last_route: 'primary' })
  expect(result.tone).toBe('ok')
  const text = result.lines.join(' ')
  expect(text).toContain(new Date(at * 1000).toLocaleString(dateTag()))
  expect(text).toContain('Сервер не ответил вовремя')
  expect(text).toContain('за последний час — 0')
  expect(text).not.toContain('os error')
  expect(dnsStatus(status).lines.join(' ')).not.toContain('за последний час')
})

it('отличает резервный DoH от отказа обоих серверов', () => {
  const p = { ...status, fallback: 0, backup_ok: 5, hour_backup: 3, hour_errors: 4, hour_failed: 1 }
  expect(dnsStatus({ ...p, last_route: 'backup' }).tone).toBe('warn')
  const failed = dnsStatus({ ...p, last_route: 'failed', last_backup_error: 'TLS: invalid certificate' })
  expect(failed.tone).toBe('bad')
  expect(failed.lines.join(' ')).toContain('Проверьте часы')
  expect(failed.lines.join(' ')).not.toContain('провайдера')
  expect(dnsError('1.1.1.1:443: Connection refused (os error 111)')).toContain('отклонил')
  expect(dnsError('Network is unreachable (os error 101)')).toContain('Нет маршрута')
})
