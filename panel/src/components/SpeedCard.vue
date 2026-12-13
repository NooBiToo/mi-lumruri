<script setup lang="ts">
// Замер с роутера: задержка до основного и запасного серверов, скорость скачивания напрямую и через VPN.
import Segmented from './Segmented.vue'
import ToggleSwitch from 'primevue/toggleswitch'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import Button from 'primevue/button'
import { Gauge } from 'lucide-vue-next'
import { manage, type SpeedPath, type SpeedResponse, type SpeedTrial, type SpeedIcmp } from '../api'
import { notify, profile } from '../store'
import { dateTag, t } from '../i18n'
import { when } from '../status'

const emit = defineEmits<{ recommend: [trial: SpeedTrial]; mtu: [mtu: number] }>()
const streams = ref<'1' | '4' | '8'>('1')
const budget = ref<'50' | '200' | '500'>('50')
const compare = ref(false)
const sending = ref(false)
let disposed = false
const st = ref<SpeedResponse | null>(null)
const busy = computed(() => sending.value || !!st.value?.running || st.value?.speed?.state === 'running')
let timer: number | undefined

async function load() {
  try {
    const r = await manage.speed()
    if (r.status === 200 && !disposed && !sending.value) st.value = r.body
  } catch { /* следующий опрос повторит запрос */ }
  clearTimeout(timer)
  if (!disposed && busy.value) timer = window.setTimeout(() => void load(), 2000)
}
async function run(full = false): Promise<void> {
  if (busy.value) return
  sending.value = true
  const tunnel = profile.value?.tunnel ?? 0
  try {
    const r = await manage.startSpeed(full ? {
      tunnel, streams: Number(streams.value) as 1 | 4 | 8, budget_mb: Number(budget.value) as 50 | 200 | 500,
      compare: compare.value && profile.value?.kind === 'trusttunnel',
    } : { tunnel })
    if (r.status !== 202) { notify.show('error', t('Не получилось'), r.body.error?.message); return }
    st.value = { ...(st.value ?? { ok: true, speed: null, issues: [] }), running: true }
    if (!disposed) timer = window.setTimeout(() => void load(), 2000)
  } catch { notify.show('error', t('Не получилось')) }
  finally { sending.value = false }
}
onMounted(() => void load())
onBeforeUnmount(() => { disposed = true; clearTimeout(timer) })

const num = (v: number) => new Intl.NumberFormat(dateTag(), { maximumFractionDigits: v < 10 ? 1 : 0 }).format(v)
const speedText = (p: SpeedPath | null | undefined) => (!p ? '…' : 'mbps' in p ? t('{n} Мбит/с', { n: num(p.mbps) }) : t('не получилось: {e}', { e: p.error }))
const pingText = (v: number | null | undefined) => (v == null ? t('не отвечает') : t('{n} мс', { n: v }))
const history = computed(() => (st.value?.history ?? []).filter((x) => x.profile === profile.value?.id))
const s = computed(() => {
  const v = st.value?.speed
  return v && (v.profile === profile.value?.id || (!v.profile && (v.tunnel_no ?? 0) === (profile.value?.tunnel ?? 0))) ? v : history.value[0]
})
const best = computed(() => {
  if (busy.value || s.value?.trials?.length !== 6) return null
  let winner: SpeedTrial | null = null
  let max = 0
  for (const row of s.value.trials) {
    if ('mbps' in row.download && row.download.mbps > max) { winner = row; max = row.download.mbps }
  }
  return winner
})
// При других движках сравниваются реальные замеры выбранного профиля.
const suggestedMtu = computed(() => {
  if (busy.value || profile.value?.kind === 'trusttunnel' || !s.value?.mtu) return null
  const byMtu = new Map<number, number[]>()
  for (const x of history.value) {
    if (!x.mtu || x.mtu < 1280 || x.mtu > 1500 || x.role !== s.value.role || x.streams !== s.value.streams ||
        x.budget_mb !== s.value.budget_mb || !!x.direct_up !== !!s.value.direct_up ||
        !x.tunnel || !('mbps' in x.tunnel) || !x.tunnel.mbps) continue
    const rates = byMtu.get(x.mtu) ?? []
    rates.push(x.tunnel.mbps)
    byMtu.set(x.mtu, rates)
  }
  if (byMtu.size < 2) return null
  const mean = (a: number[]) => a.reduce((sum, x) => sum + x, 0) / a.length
  return [...byMtu.entries()].sort((a, b) => mean(b[1]) - mean(a[1]))[0]?.[0]
})
const cores = (arr: number[]) => arr.map((c) => Math.round(c) + '%').join(' · ')
const quality = (v: SpeedIcmp) => [pingText(v.latency), pingText(v.jitter), v.loss == null ? '—' : num(v.loss) + '%'].join(' / ')
const hasBackup = computed(() => !!profile.value?.backup)
</script>

<template>
  <div class="card speed" role="group" aria-labelledby="speed-title">
    <h2 id="speed-title" class="card__title">{{ t('Скорость и задержка') }}</h2>
    <p class="hint">{{ t('Быстрый замер с роутера скачает до 50 МБ напрямую и через выбранный VPN суммарно.') }}</p>
    <dl v-if="s" class="speed__grid">
      <dt>{{ t('Задержка до основного сервера') }}</dt><dd>{{ pingText(s.ping.primary) }}</dd>
      <template v-if="hasBackup || s.ping.backup != null"><dt>{{ t('Задержка до запасного сервера') }}</dt><dd>{{ pingText(s.ping.backup) }}</dd></template>
      <dt>{{ t('Скорость напрямую') }}</dt><dd>{{ speedText(s.direct) }}</dd>
      <dt>{{ t('Скорость через VPN') }}</dt><dd :class="{ speed__vpn: s.tunnel && 'mbps' in s.tunnel }">{{ speedText(s.tunnel) }}</dd>
      <template v-if="s.direct_up">
        <dt>{{ t('Отдача напрямую') }}</dt><dd>{{ speedText(s.direct_up) }}</dd>
        <dt>{{ t('Отдача через VPN') }}</dt><dd>{{ speedText(s.tunnel_up) }}</dd>
      </template>
      <template v-if="s.direct_cpu?.length"><dt>CPU</dt><dd>{{ cores(s.direct_cpu) }}</dd></template>
      <template v-if="s.tunnel_cpu?.length"><dt>CPU · VPN</dt><dd>{{ cores(s.tunnel_cpu) }}</dd></template>
      <template v-if="s.direct_pps != null"><dt>{{ t('Пакетов/с') }}</dt><dd>{{ num(s.direct_pps) }}</dd></template>
      <template v-if="s.tunnel_pps != null"><dt>VPN · {{ t('Пакетов/с') }}</dt><dd>{{ num(s.tunnel_pps) }}</dd></template>
      <template v-if="s.mtu"><dt>MTU</dt><dd>{{ s.mtu }}</dd></template>
    </dl>
    <div v-if="s?.direct_icmp || s?.tunnel_icmp" class="hint">
      {{ t('ICMP до 1.1.1.1 · задержка / джиттер / потери') }}
      <div v-if="s.direct_icmp">{{ t('Напрямую') }} · {{ quality(s.direct_icmp) }}</div>
      <div v-if="s.tunnel_icmp">VPN · {{ quality(s.tunnel_icmp) }}</div>
    </div>
    <div class="speed__foot">
      <Button :label="busy ? t('Замеряю…') : t('Замерить')" :loading="busy" :disabled="busy" severity="secondary" variant="outlined" @click="run()">
        <template #icon><Gauge :size="16" class="p-button-icon-left" aria-hidden="true" /></template>
      </Button>
      <span v-if="s && s.state === 'done'" class="meta">{{ t('Замер {d}', { d: when(s.at) }) }}</span>
    </div>
    <details class="speed__more">
      <summary>{{ t('Расширенный замер') }}</summary>
      <div class="speed__options">
        <span>{{ t('Потоки') }}</span>
        <Segmented v-model="streams" name="streams" :label="t('Потоки')" :options="[{value:'1',label:'1'}, {value:'4',label:'4'}, {value:'8',label:'8'}]" />
        <span>{{ t('Объём тестовых данных, МБ') }}</span>
        <Segmented v-model="budget" name="budget" :label="t('Объём тестовых данных, МБ')" :options="[{value:'50',label:'50'}, {value:'200',label:'200'}, {value:'500',label:'500'}]" />
        <label v-if="profile?.kind === 'trusttunnel'" class="speed__foot">
          <ToggleSwitch v-model="compare" input-id="speed-compare" />
          {{ t('Сравнить HTTP/2 и HTTP/3 при трёх MTU') }}
        </label>
        <span v-if="compare" class="hint">{{ t('Шесть дополнительных подключений к основному серверу. Проверьте лимит сессий. Настройки сохраняются вручную.') }}</span>
        <Button :disabled="busy" :label="t('Измерить загрузку и отдачу')" severity="secondary" @click="run(true)" />
      </div>
    </details>
    <template v-if="s?.trials?.length">
      <dl class="speed__grid" aria-live="polite">
        <template v-for="row in s.trials" :key="row.protocol + row.mtu">
          <dt>{{ row.protocol === 'http3' ? 'HTTP/3' : 'HTTP/2' }} · MTU {{ row.mtu }}</dt><dd>{{ speedText(row.download) }}</dd>
        </template>
      </dl>
      <Button v-if="best && profile?.kind === 'trusttunnel'" :label="t('В форму · {protocol}, MTU {mtu}', { protocol: best.protocol === 'http3' ? 'HTTP/3' : 'HTTP/2', mtu: best.mtu })" severity="secondary" variant="outlined" @click="emit('recommend', best)" />
    </template>
    <Button v-if="suggestedMtu" :label="t('Лучший MTU из истории · {mtu}', { mtu: suggestedMtu })" severity="secondary" variant="outlined" @click="emit('mtu', suggestedMtu)" />
    <details v-if="history.length" class="speed__more">
      <summary>{{ t('Последние замеры') }}</summary>
      <div v-for="(row, i) in history" :key="i" class="speed__history">
        <span class="meta">{{ when(row.at) }} · ×{{ row.streams }} <template v-if="row.mtu">· MTU {{ row.mtu }}</template> · {{ row.role === 'backup' ? t('Запасной') : t('Основной') }}</span>
        <span>VPN ↓ {{ speedText(row.tunnel) }} <template v-if="row.tunnel_up">↑ {{ speedText(row.tunnel_up) }}</template></span>
      </div>
    </details>
  </div>
</template>

<style scoped>
.speed__grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); overflow-wrap: anywhere; justify-content: start; gap: 0.35rem 1.25rem; margin: 0.5rem 0; }
.speed__grid dt { color: var(--muted, inherit); }
.speed__grid dd { margin: 0; font-variant-numeric: tabular-nums; font-weight: 600; }
.speed__vpn { color: var(--vpn, #2f7d5b); }
.speed__foot { display: flex; flex-wrap: wrap; align-items: center; gap: 0.75rem; }
.speed__more { margin-top: 1rem; }
.speed__more summary { cursor: pointer; font-weight: 600; }
.speed__options, .speed__history { display: grid; gap: .55rem; margin-top: .8rem; justify-items: start; }
.speed__history { font-variant-numeric: tabular-nums; gap: .15rem; }
.speed :deep(.p-button-label) { white-space: normal; }
</style>
