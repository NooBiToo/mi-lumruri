import { describe, expect, it } from 'vitest'
import { discordStrategies } from './zapret'
import type { Config, Lease, ListCatalog, ManageResponse } from './api'
import { defaultSimple, toConfig } from './simple'
import { applyFailure, deviceLabel, deviceRows, isRandomMac, shortVendor, failureText, zapretIdle, knownDevices, lines, moduleProblems, plural, readSimple, sitesSummary, strategyLabel, testedAt, tunnelState, when, zapretProgress, zapretResult } from './status'

it('показывает все стратегии Discord и распознаёт двузначные номера', () => {
  const options = discordStrategies()
  expect(options.map(o => o.id)).toEqual(['auto', ...Array.from({ length: 15 }, (_, i) => 'd' + (i + 1))])
  expect(options.every(o => o.desc && o.label)).toBe(true)
  expect(strategyLabel({ strategy: 'auto', youtube: 'auto', discord: 'd15' })).toBe('Discord 15')
})

const fresh: Config = { version: 1, profiles: [], networks: [], devices: [], groups: [], rules: [], default_action: { type: 'direct' } }
const profile = { id: 'tt', name: 'Мой сервер', kind: 'trusttunnel' as const, on_failure: 'block' as const,
  endpoint: { server: '203.0.113.10', port: 443, sni: 'vpn.example.com', username: 'alice', quic: false, anti_dpi: false } }
const catalog: ListCatalog = { source: 's', commit: 'c', date: '2026-11-09', services: [
  { id: 'youtube', name: 'YouTube', group: 'Сервисы', domains: 'Services/youtube.lst', ipv4: null },
  { id: 'telegram', name: 'Telegram', group: 'Сервисы', domains: 'Services/telegram.lst', ipv4: 'Subnets/IPv4/telegram.lst' },
  { id: 'discord', name: 'Discord', group: 'Сервисы', domains: 'Services/discord.lst', ipv4: null },
  { id: 'tiktok', name: 'TikTok', group: 'Сервисы', domains: 'Services/tiktok.lst', ipv4: null },
] }
const lan = { bridge: 'br-lan', subnet: '192.168.31.0/24', address: '192.168.31.1' }
const st = (service: unknown, extra: Partial<ManageResponse> = {}): ManageResponse => ({ ok: true, service, issues: [], ...extra })
const lease = (mac: string, hostname: string, ip = '192.168.31.20'): Lease => ({ mac, ip, hostname, device: null })

describe('status', () => {
  it('склоняет числа', () => {
    expect(plural(1, 'сайт', 'сайта', 'сайтов')).toBe('1 сайт')
    expect(plural(3, 'сайт', 'сайта', 'сайтов')).toBe('3 сайта')
    expect(plural(12, 'сайт', 'сайта', 'сайтов')).toBe('12 сайтов')
  })

  it('свежая установка — простые настройки по умолчанию, а не «изменено вручную»', () => {
    expect(readSimple(fresh)).toEqual({ canonical: true, simple: defaultSimple() })
    expect(readSimple({ ...fresh, profiles: [profile] })).toEqual({ canonical: true, simple: defaultSimple() })
    expect(readSimple({ ...fresh, networks: [{ id: 'guest', name: 'G', ssid: 'G' }] }).canonical).toBe(false)
    const cfg = toConfig({ ...fresh, profiles: [profile] }, { ...defaultSimple(), services: ['youtube'] }, lan, catalog, [])
    expect(readSimple(cfg)).toMatchObject({ canonical: true, simple: { services: ['youtube'] } })
  })

  it('состояние туннеля простыми словами', () => {
    const cfg = { ...fresh, profiles: [profile] }
    const on = { ...defaultSimple(), services: ['youtube'] }
    expect(tunnelState(st({ engines: { service: true } }), fresh, defaultSimple()).title).toBe('Сервер VPN не настроен')
    expect(tunnelState(st({ engines: { service: true, trusttunnel: true } }), cfg, { ...on, enabled: false }).title).toBe('VPN выключен')
    expect(tunnelState(st(null), cfg, on).tone).toBe('bad')
    expect(tunnelState(st({ engines: { service: true, trusttunnel: true } }, { apply_pending: true }), cfg, on).title).toBe('Применяю настройки…')
    expect(tunnelState(st({ engines: { service: true, trusttunnel: true } }), cfg, on)).toEqual({ tone: 'ok', title: 'VPN работает', detail: null })
    expect(tunnelState(st({ engines: { service: true, trusttunnel: false } }), cfg, on).tone).toBe('bad')
    // процесс жив, но к серверу не подключён — «Нет связи», а не «VPN работает»
    expect(tunnelState(st({ engines: { service: true, trusttunnel: true }, connected: { trusttunnel: false } }), cfg, on)).toMatchObject({ tone: 'bad', title: 'Нет связи с сервером VPN' })
    expect(tunnelState(st({ engines: { service: true, trusttunnel: true }, connected: { trusttunnel: true } }), cfg, on).title).toBe('VPN работает')
    const direct = { ...cfg, profiles: [{ ...profile, on_failure: 'direct' as const }] }
    expect(tunnelState(st({ engines: { service: true, trusttunnel: false } }), direct, on).tone).toBe('warn')
    expect(tunnelState(st({ engines: { service: true } }), cfg, defaultSimple()).title).toBe('VPN готов')
    // сервер VLESS из подписки: адреса в endpoint нет, есть сводка proxy; процесс туннеля — singbox<n>
    const vless = { ...fresh, profiles: [{ id: 'p1', name: 'EE', kind: 'vless' as const, on_failure: 'block' as const, tunnel: 0, proxy: { server: '31.77.253.129', port: 443 } }] }
    expect(tunnelState(st({ engines: { service: true, singbox0: true } }), vless, on)).toEqual({ tone: 'ok', title: 'VPN работает', detail: null })
    expect(tunnelState(st({ engines: { service: true, singbox0: false } }), vless, on).title).toBe('Нет связи с сервером VPN')
  })

  it('сбой применения: «Настройки не применены» с причиной, а не «Нет связи с сервером VPN»', () => {
    const cfg = { ...fresh, profiles: [profile] }
    const on = { ...defaultSimple(), services: ['youtube'] }
    // полное применение не прошло, защитный вызов прошёл (guard): причина — сбой применения
    const applyFail = { engines: { service: true, trusttunnel: false }, protection: 'guard', last_apply: { tag: 'panel-request-guard', exit: 0 },
      render: { ok: true }, apply: { tag: 'panel-request', exit: 3, error: 'iptables-restore: строка 3 не принята' } }
    expect(tunnelState(st(applyFail), cfg, on)).toEqual({ tone: 'bad', title: 'Настройки не применены',
      detail: 'Iptables-restore: строка 3 не принята. Действует защита: сайты из списка не откроются, пока настройки не применятся.' })
    // рендер не прошёл: роутер по прежним настройкам, даже если туннель работает и VPN выключен в панели
    const renderFail = { engines: { service: true, trusttunnel: true }, protection: 'full', render: { ok: false, error: 'настройки не разобраны' }, apply: { exit: 0 } }
    expect(tunnelState(st(renderFail), cfg, on)).toEqual({ tone: 'bad', title: 'Настройки не применены', detail: 'Настройки не разобраны. Роутер работает по прежним настройкам.' })
    expect(tunnelState(st(renderFail), cfg, { ...on, enabled: false }).title).toBe('Настройки не применены')
    // без текста причины — код; длинная причина обрезается
    expect(applyFailure({ apply: { exit: 2 } })).toBe('ошибка применения (код 2)')
    expect(applyFailure({ render: { ok: false, error: 'x'.repeat(300) } })?.length).toBe(201)
    // новая попытка уже в очереди — «Применяю», а не прежний сбой; служба стоит — о службе
    expect(tunnelState(st(applyFail, { apply_pending: true }), cfg, on).title).toBe('Применяю настройки…')
    expect(tunnelState(st({ ...applyFail, engines: { service: false } }), cfg, on).title).toBe('Служба роутера не запущена')
    // успешные рендер и применение — как раньше
    expect(applyFailure({ render: { ok: true }, apply: { exit: 0, error: null } })).toBeNull()
    expect(tunnelState(st({ engines: { service: true, trusttunnel: true }, render: { ok: true }, apply: { exit: 0 } }), cfg, on).title).toBe('VPN работает')
    // VPN выключен — и Zapret выключен, кроме сайтов с обходом блокировок
    expect(tunnelState(st({ engines: { service: true } }), cfg, { ...on, enabled: false }).detail).toMatch(/Zapret\) тоже выключен/)
    expect(tunnelState(st({ engines: { service: true } }), cfg, { ...on, enabled: false, zapretDomains: ['rutracker.org'] }).detail)
      .toMatch(/Сайты с обходом блокировок по-прежнему открываются с Zapret/)
  })

  it('имена устройств: аренда, поверх — настройки, поверх — переименование', () => {
    const cfg = { ...fresh, devices: [{ id: 'dev-a', name: 'Телевизор', mac: 'AA:BB:CC:00:00:01', network: 'home' }] }
    const leases = [lease('aa:bb:cc:00:00:01', 'android-1234'), lease('aa:bb:cc:00:00:02', 'iPhone'), lease('aa:bb:cc:00:00:03', '')]
    expect(knownDevices(leases, cfg, {})).toEqual([{ mac: 'aa:bb:cc:00:00:01', name: 'Телевизор' }, { mac: 'aa:bb:cc:00:00:02', name: 'iPhone' }])
    expect(knownDevices(leases, cfg, { 'aa:bb:cc:00:00:01': ' ТВ в спальне ', 'aa:bb:cc:00:00:02': '  ' }))
      .toEqual([{ mac: 'aa:bb:cc:00:00:01', name: 'ТВ в спальне' }, { mac: 'aa:bb:cc:00:00:02', name: 'iPhone' }])
    // toConfig с этим списком сохраняет имя из настроек, а не из аренды
    const out = toConfig({ ...cfg, profiles: [profile] }, { ...defaultSimple(), devices: ['aa:bb:cc:00:00:01'] }, lan, catalog, knownDevices(leases, cfg, {}))
    expect(out.devices[0]?.name).toBe('Телевизор')
  })

  it('список устройств: сначала в сети, выбранные не в сети остаются', () => {
    const cfg = { ...fresh, devices: [{ id: 'dev-z', name: 'Ноутбук', mac: 'aa:bb:cc:00:00:09', network: 'home' }] }
    const rows = deviceRows([lease('aa:bb:cc:00:00:02', 'iPhone'), lease('aa:bb:cc:00:00:03', '')], cfg, {}, ['aa:bb:cc:00:00:07'])
    expect(rows.map((r) => [r.mac.slice(-2), r.name, r.online])).toEqual([['02', 'iPhone', true], ['03', '', true], ['09', 'Ноутбук', false], ['07', '', false]])
  })

  it('имена устройств: объявленное в сети точнее DHCP, имя пользователя важнее всего; подпись без имени', () => {
    const cfg = { ...fresh, device_names: { 'aa:bb:cc:00:00:02': 'Телефон Эрлана' } }
    const tv = { ...lease('aa:bb:cc:00:00:01', 'android-1234'), vendor: 'SAMSUNG ELECTRONICS CO.,LTD', found: { name: 'Гостиная', kind: 'tv', model: 'Chromecast', source: 'mdns' as const, seen: 1 } }
    const ph = { ...lease('aa:bb:cc:00:00:02', 'iPhone'), found: { name: 'iPhone Эрлана', kind: 'phone', source: 'mdns' as const, seen: 1 } }
    const anon = { ...lease('a2:61:34:76:10:68', ''), random: true }
    const hp = { ...lease('3c:d9:2b:00:00:05', ''), vendor: 'Hewlett Packard' }
    const rows = deviceRows([tv, ph, anon, hp], cfg, {}, [])
    const by = (m: string) => rows.find((r) => r.mac === m)!
    expect([by('aa:bb:cc:00:00:01').name, by('aa:bb:cc:00:00:01').kind, by('aa:bb:cc:00:00:01').named]).toEqual(['Гостиная', 'tv', false])
    expect([by('aa:bb:cc:00:00:02').name, by('aa:bb:cc:00:00:02').named]).toEqual(['Телефон Эрлана', true])
    expect(deviceLabel(by('a2:61:34:76:10:68'))).toBe('Устройство со скрытым адресом')
    expect(deviceLabel(by('3c:d9:2b:00:00:05'))).toBe('Устройство Hewlett Packard')
    expect(deviceLabel({ name: '', vendor: null, random: false })).toBe('Устройство без имени')
    expect(shortVendor('SAMSUNG ELECTRONICS CO.,LTD')).toBe('Samsung')
    expect(shortVendor('HUAWEI TECHNOLOGIES CO.,LTD')).toBe('Huawei')
    expect(shortVendor('Apple, Inc.')).toBe('Apple')
    expect(isRandomMac('a2:61:34:76:10:68') && !isRandomMac('f4:3b:d8:ca:c8:1c')).toBe(true)
    // имена пользователя переносятся в полные настройки и не отмечают устройство
    const out = toConfig({ ...cfg, profiles: [profile] }, defaultSimple(), lan, catalog, knownDevices([tv, ph], cfg, {}))
    expect(out.device_names).toEqual({ 'aa:bb:cc:00:00:02': 'Телефон Эрлана' })
    expect(out.devices).toEqual([])
  })

  it('поля «по домену в строке» и сводка', () => {
    expect(lines(' a.com\n\nb.com, c.com ;d.com ')).toEqual(['a.com', 'b.com', 'c.com', 'd.com'])
    expect(sitesSummary({ ...defaultSimple(), services: ['youtube', 'telegram', 'discord', 'tiktok'], customDomains: ['a.com', 'b.com'] }, catalog))
      .toBe('YouTube, Telegram, Discord и ещё 1 · 2 своих сайта')
    expect(sitesSummary(defaultSimple(), catalog)).toBe('Пока ничего не выбрано')
    expect(sitesSummary({ ...defaultSimple(), mode: 'all', exceptions: ['a.ru'] }, catalog)).toBe('Все сайты, кроме 1 исключения')
  })

  it('Zapret: без id стратегий — название, прогресс и итог подбора', () => {
    expect(strategyLabel(undefined)).toBe('Автоматически (рекомендуется)')
    expect(strategyLabel({ strategy: 'auto', youtube: 'auto' })).toBe('Автоматически (рекомендуется)')
    expect(strategyLabel({ strategy: 'v4', youtube: 'auto' })).toBe('Способ 4')
    expect(strategyLabel({ strategy: 'auto', youtube: 'yv12' })).toBe('YouTube: способ 12')
    expect(strategyLabel({ strategy: 'v99', youtube: 'auto' })).toBe('Другой способ')
    const done = { state: 'done' as const, started: 1763540000, finished: 1763540200, control: { opened: 12, total: 54 }, best: { id: 'v4', opened: 47 }, applied: true,
      message: 'Применена стратегия v4: открылось 47 из 54, без Zapret — 12' }
    expect(testedAt(done)).toBe(1763540200)
    expect(strategyLabel({ strategy: 'v4', youtube: 'yv2' }, done)).toBe(`Способ 4, YouTube: способ 2 — подобран автоматически ${when(1763540200)}`)
    // способ выбран вручную, а не подбором
    expect(strategyLabel({ strategy: 'v7', youtube: 'auto' }, done)).toBe('Способ 7')
    expect(testedAt({ ...done, applied: false })).toBeNull()
    expect(zapretProgress({ state: 'running', progress: { done: 4, total: 11, current: 'v4' } })).toBe('Проверяю способы обхода: 5 из 11')
    expect(zapretProgress({ state: 'running', progress: { done: 0, total: 11, current: 'control' } })).toBe('Проверяю, что открывается без обхода: 1 из 11')
    expect(zapretResult(done)).toEqual({ summary: 'Открылось 47 из 54, без обхода — 12', message: 'Лучший способ применён.' })
    expect(zapretResult({ ...done, applied: false }).message).toBe('Способа лучше, чем без обхода, не нашлось — оставлен прежний.')
    const failed = zapretResult({ state: 'failed', message: 'Стратегия v4 при повторной проверке хуже, но вернуть прежнюю (v3) не удалось; действует v4' })
    expect(failed.message).not.toMatch(/[vV]\d/)
    expect(failed.message).toBe('Способ при повторной проверке хуже, но вернуть прежний не удалось; действует новый способ')
  })

  it('Zapret: сбой отката — без «general=…» и id, «прежний способ»', () => {
    // формат до 0.3.0: ZT_LEFT в конце сообщения
    expect(failureText('Подбор прервался; не удалось вернуть прежнюю стратегию: general=v3 youtube=yv2'))
      .toBe('Подбор прервался; не удалось вернуть прежний способ')
    expect(failureText('Подбор прерван; настройки не изменены; не удалось вернуть прежнюю стратегию: general=auto'))
      .toBe('Подбор прерван; настройки не изменены; не удалось вернуть прежний способ')
    // формат 0.3.0: слова вместо id
    expect(failureText('Подбор прервался; не удалось вернуть прежний способ (для всех сайтов, для YouTube)'))
      .toBe('Подбор прервался; не удалось вернуть прежний способ (для всех сайтов, для YouTube)')
    expect(failureText('Подбор прервался; прежняя стратегия восстановлена')).toBe('Подбор прервался; прежний способ восстановлен')
    expect(failureText('Подбор прервался; стратегию уже сменили вручную — она оставлена')).toBe('Подбор прервался; способ уже сменили вручную — он оставлен')
    for (const m of ['Найденный способ при повторной проверке оказался хуже, но вернуть прежний не удалось; действует найденный', undefined]) {
      expect(failureText(m)).not.toMatch(/\b(?:y?v\d+|general|youtube|auto)\b|прежнюю/)
    }
  })

  it('Zapret не действует: VPN выключен или всё через VPN для всех без исключений', () => {
    const z = { ...defaultSimple(), rest: 'zapret' as const }
    expect(zapretIdle(z)).toBeNull()
    expect(zapretIdle({ ...z, rest: 'direct' })).toBeNull()
    expect(zapretIdle({ ...z, enabled: false })).toMatch(/VPN выключен/)
    expect(zapretIdle({ ...z, mode: 'all' })).toMatch(/все сайты всех устройств идут через VPN/)
    // исключения или не все устройства — остальной трафик идёт с Zapret
    expect(zapretIdle({ ...z, mode: 'all', exceptions: ['bank.ru'] })).toBeNull()
    expect(zapretIdle({ ...z, mode: 'all', devices: ['aa:bb:cc:00:00:01'] })).toBeNull()
    expect(zapretIdle(null)).toBeNull()
    // сайты с обходом блокировок действуют всегда: подбирать есть на чём
    expect(zapretIdle({ ...z, enabled: false, zapretServices: ['youtube'] })).toBeNull()
    expect(zapretIdle({ ...z, mode: 'all', zapretDomains: ['rutracker.org'] })).toBeNull()
    // …но не без устройств
    expect(zapretIdle({ ...z, enabled: false, zapretServices: ['youtube'], devices: [] })).toMatch(/VPN выключен/)
  })

  it('недоступный модуль сервера: пометка в шапке и у выбора сервера', () => {
    const vless = { ...fresh, profiles: [{ id: 'p1', name: 'VPND', kind: 'vless' as const, on_failure: 'block' as const, tunnel: 0, proxy: { server: '1.2.3.4', port: 443 } }] }
    const on = { ...defaultSimple(), services: ['youtube'] }
    const mod = (state: 'ok' | 'missing' | 'bad' | 'unknown' | null) => ({ name: 'sing-box', title: 'sing-box', version: '1', protocols: [], kinds: ['vless' as const, 'hysteria2' as const], download_bytes: 0, need_bytes: 0, ram_bytes: 0,
      installed: state ? { version: '1', path: '/mnt/usb/x', installed: 0, state, update: false } : null, used_by: ['VPND'] })
    expect(moduleProblems([mod('ok')], vless.profiles)).toEqual([])
    expect(moduleProblems([mod('unknown')], vless.profiles)).toEqual([])
    expect(moduleProblems([mod('missing')], [profile])).toEqual([])
    const missing = moduleProblems([mod('missing')], vless.profiles)
    expect(missing).toEqual([{ name: 'sing-box', title: 'sing-box', state: 'missing', servers: [{ id: 'p1', name: 'VPND' }] }])
    expect(moduleProblems([mod(null)], vless.profiles)[0]?.state).toBe('absent')
    // программа ещё работает из памяти роутера — предупреждение, не отказ
    const alive = tunnelState(st({ engines: { service: true, singbox0: true }, connected: { singbox0: true } }), vless, on, missing)
    expect(alive).toMatchObject({ tone: 'warn', title: 'Накопитель с модулем sing-box не подключён' })
    expect(alive.detail).toMatch(/«VPND» работает только до перезагрузки/)
    // не запущена — «не работает»
    expect(tunnelState(st({ engines: { service: true } }), vless, on, missing)).toMatchObject({ tone: 'bad', title: 'Накопитель с модулем sing-box не подключён' })
    expect(tunnelState(st({ engines: { service: true, singbox0: true } }), vless, on, moduleProblems([mod('bad')], vless.profiles)).title).toBe('Модуль sing-box повреждён')
    // без проблем — как раньше
    expect(tunnelState(st({ engines: { service: true, singbox0: true } }), vless, on, [])).toMatchObject({ tone: 'ok', title: 'VPN работает' })
    // основной сервер в порядке, недоступен модуль другого — предупреждение
    const two = { ...vless, profiles: [{ ...profile, tunnel: 0 }, { ...vless.profiles[0]!, tunnel: 1 }] }
    const w = tunnelState(st({ engines: { service: true, trusttunnel: true } }), two, on, moduleProblems([mod('missing')], two.profiles))
    expect(w.tone).toBe('warn')
  })

  it('Zapret: применён только способ для YouTube — цифры прохода YouTube', () => {
    const t = { state: 'done' as const, control: { opened: 3, total: 54 }, best: { id: 'v2', opened: 3 }, general: false,
      youtube: { id: 'yv2', opened: 2, total: 2, control: 0 }, applied: true, message: '' }
    expect(zapretResult(t)).toEqual({ summary: 'YouTube: открылось 2 из 2, без обхода — 0',
      message: 'Для всех сайтов лучше не нашлось — оставлен прежний способ; для YouTube применён лучший.' })
    // применены оба — общий результат
    expect(zapretResult({ ...t, general: true }).summary).toBe('Открылось 3 из 54, без обхода — 3')
    // файл до 0.3.0 без поля general — как раньше
    expect(zapretResult({ ...t, general: undefined }).message).toBe('Лучший способ применён.')
  })

})
