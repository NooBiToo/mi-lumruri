import type { DnsProxyStatus } from './api'
import { dateTag, t } from './i18n'

export function dnsError(error: string): string {
  if (/os error (11|110|10060)\b|temporarily unavailable|timed? ?out|would block/i.test(error)) return t('Сервер не ответил вовремя')
  if (/certificate|certificat|сертификат/i.test(error)) return t('Не удалось проверить сертификат. Проверьте часы роутера')
  if (/unreachable|no route|os error (101|113)\b/i.test(error)) return t('Нет маршрута до DNS-сервера')
  if (/refused|os error 111\b/i.test(error)) return t('Сервер отклонил подключение')
  if (/reset|broken pipe|closed|закрыл|unexpected eof|os error (32|104)\b/i.test(error)) return t('Соединение с сервером прервалось')
  if (/SERVFAIL/i.test(error)) return t('DNS-сервер не смог обработать запрос')
  if (/TLS/i.test(error)) return t('Не удалось установить защищённое соединение')
  if (/^HTTP \d{3}$/.test(error)) return t('Сервер вернул ошибку {code}', { code: error })
  return t('Не удалось получить ответ от DNS-сервера')
}

export function dnsStatus(p: DnsProxyStatus, tunnel = false) {
  const via = p.upstream.startsWith('dot') ? 'DoT' : 'DoH'
  const route = p.last_route ?? (p.upstream_ok ? 'primary' : p.fallback ? 'provider' : p.failed ? 'failed' : null)
  const tone = route === 'failed' ? 'bad' : route === 'provider' || route === 'backup' ? 'warn' : 'ok'
  const lines: string[] = []
  if (route === 'failed') lines.push(t('Последний запрос остался без ответа'))
  if (route === 'backup') lines.push(t('На последний запрос ответил резервный DoH'))
  if (route === 'provider') lines.push(t('На последний запрос ответил DNS провайдера'))
  if (!route) lines.push(t('Включён ({via}), вопросов пока не было', { via }))
  else {
    const totals = [t('Ответов по {via} с запуска — {n}', { via, n: p.upstream_ok })]
    if (p.backup_ok) totals.push(t('резервный DoH — {n}', { n: p.backup_ok }))
    if (p.fallback) totals.push(t('DNS провайдера — {n}', { n: p.fallback }))
    lines.push(totals.join(' · '))
  }
  if (p.hour_errors != null) {
    const hour = [t('Сбоев за последний час — {n}', { n: p.hour_errors })]
    if (p.hour_backup) hour.push(t('резервный DoH — {n}', { n: p.hour_backup }))
    if (p.hour_fallback) hour.push(t('DNS провайдера — {n}', { n: p.hour_fallback }))
    if (!tunnel && p.hour_failed) hour.push(t('без ответа — {n}', { n: p.hour_failed }))
    lines.push(hour.join(' · '))
  }
  if (p.last_error) {
    const at = p.last_error_at ? new Date(p.last_error_at * 1000).toLocaleString(dateTag()) : ''
    lines.push([t('Последняя ошибка'), at, dnsError(p.last_error)].filter(Boolean).join(' · '))
    if (p.last_backup_error) lines.push(t('Резервный DoH · {error}', { error: dnsError(p.last_backup_error) }))
  }
  return { tone, lines }
}
