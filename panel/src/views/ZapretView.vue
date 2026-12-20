<script setup lang="ts">
// Zapret: состояние nfqws2, способ обхода (вручную или подбором), автопроверка способа по расписанию.
// Что открывать с обходом блокировок, выбирается на «Сайтах».
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Button from 'primevue/button'
import Message from 'primevue/message'
import Select from 'primevue/select'
import { api, type ZapretCheck, type ZapretConfig, type ZapretTestState } from '../api'
import { config, loadConfig, save, saveZapret, service, simple } from '../store'
import { usesZapret, when, zapretIdle, zapretProgress, zapretResult } from '../status'
import { AUTO, discordStrategies, videoStrategies, generalStrategies, youtubeStrategies, quicStrategies, pickedByTest } from '../zapret'
import { saveNow, saveStatus } from '../autosave'
import { t } from '../i18n'
import Segmented from '../components/Segmented.vue'

const emit = defineEmits<{ navigate: [tab: 'sites'] }>()

// ---- состояние ----
const used = computed(() => usesZapret(simple.value))
const idle = computed(() => zapretIdle(simple.value))
const nfqwsUp = computed(() => ((service.value?.service as { engines?: Record<string, boolean> } | undefined)?.engines?.nfqws2) !== false)
const stateTone = computed(() => (!used.value || idle.value ? 'idle' : nfqwsUp.value ? 'ok' : 'bad'))
const stateText = computed(() => (!used.value ? t('Не используется') : idle.value ? t('Сейчас не нужен') : nfqwsUp.value ? t('Работает') : t('nfqws2 не запущен')))
const stateDetail = computed(() => {
  const s = simple.value
  if (!s || !used.value) return t('Обход блокировок включается на «Сайтах»: для отдельных сервисов (Zapret на плитке) или для всех остальных сайтов')
  if (idle.value) return idle.value
  const parts: string[] = []
  if (s.zapretServices.length || s.zapretDomains.length) parts.push(t('сайты с обходом блокировок'))
  if (s.rest === 'zapret' && s.enabled) parts.push(t('все остальные сайты'))
  return nfqwsUp.value ? t('Обрабатывает: {what}', { what: parts.join(t(' и ')) }) : t('Программа обхода не запущена. Откройте «Диагностику» — там видно, почему')
})

// ---- подбор способа ----
const test = ref<ZapretTestState | null>(null)
const testError = ref<string | null>(null)
const fallback = ref<string[]>([])
const catalog = ref('')
const ecmStatus = ref('')
let ecmRefresh: number | undefined
const labels = computed<Record<string, string>>(() => ({
  home: 'YouTube', api: 'YouTube API', images: 'i.ytimg.com', cdn: 'redirector.googlevideo.com',
  discordApi: 'Discord API', gateway: 'Discord Gateway', discordReadyMs: 'Discord API + WebSocket',
  general: t('Другие сайты'), youtube: 'YouTube', discord: 'Discord', video: 'Google Video', quic: 'QUIC',
}))
let poll: number | undefined
let refresh: number | undefined
let unmounted = false
async function readTest() {
  const r = await api.zapretTest()
  if (unmounted || !r.body.ok || !r.body.test) return
  fallback.value = r.body.fallback ?? []
  catalog.value = r.body.catalog ?? ''
  ecmStatus.value = r.body.acceleration ?? ''
  const was = test.value?.state
  test.value = r.body.test
  const running = r.body.test.state === 'running' || r.body.requested
  if (r.body.requested) test.value = { ...test.value, state: 'running' }
  if (running && poll === undefined) poll = window.setInterval(() => void readTest(), 2000)
  if (!running && poll !== undefined) { clearInterval(poll); poll = undefined }
  // подбор мог сменить способ: перечитать настройки
  if (was === 'running' && !running) await loadConfig()
}
async function startTest(mode: 'quick' | 'catalog' = 'quick') {
  testError.value = null
  const r = await api.startZapretTest(mode)
  if (unmounted) return
  if (r.status === 202 || r.status === 409) {
    test.value = { ...(test.value ?? {}), state: 'running', progress: undefined }
    if (poll === undefined) poll = window.setInterval(() => void readTest(), 2000)
  } else testError.value = r.body.error?.message ?? t('Ошибка {status}', { status: r.status })
}
const running = computed(() => test.value?.state === 'running')
const progress = computed(() => {
  const p = test.value?.progress
  return p && p.total ? Math.round((Math.min(p.done, p.total) / p.total) * 100) : null
})
const result = computed(() => (test.value && (test.value.state === 'done' || test.value.state === 'failed') ? zapretResult(test.value) : null))

// ---- ручной выбор способа: сохраняется сразу ----
const discord = ref(config.value?.zapret?.discord ?? AUTO)
const video = ref(config.value?.zapret?.video ?? AUTO)
const reserve = ref(config.value?.zapret?.vpn_fallback ?? false)
const initial = config.value?.zapret?.acceleration
const mode = ref<'stock' | 'compatible' | 'manual'>(initial?.mode ?? 'stock')
const packets = ref(initial?.mode === 'manual' ? initial.packets : 12)
const packetOptions = Array.from({ length: 63 }, (_, i) => i + 2)
const accelerationModes = computed(() => [
  { id: 'stock', label: t('Штатный') },
  { id: 'compatible', label: t('Совместимый (рекомендуется)') },
  { id: 'manual', label: t('Ручной') },
])
const accelerationHint = computed(() => {
  if (ecmStatus.value === 'error') return t('Не удалось изменить ускорение. Проверьте диагностику.')
  if (mode.value === 'stock') return t('Роутер сам решает, когда включить ускорение.')
  if (ecmStatus.value === 'unsupported') return t('На этой прошивке настройка недоступна. Сохранённый режим не применяется.')
  if (ecmStatus.value === 'external') return t('На роутере уже задано другое значение. Мы оставили его без изменений.')
  if (ecmStatus.value === 'inactive' || !used.value || idle.value) return t('Настройка начнёт действовать при запуске Zapret.')
  const count = mode.value === 'compatible' ? 12 : packets.value
  return ecmStatus.value === String(count) ? t('Применено на роутере. Пакетов до ускорения — {n}.', { n: count })
    : t('Пакетов до ускорения — {n}. Ждём подтверждения роутера.', { n: count })
})
const DISCORD_STRATEGIES = computed(discordStrategies)
const VIDEO_STRATEGIES = computed(videoStrategies)
const general = ref(config.value?.zapret?.strategy ?? AUTO)
const youtube = ref(config.value?.zapret?.youtube ?? AUTO)
const quic = ref(config.value?.zapret?.quic ?? AUTO)
function syncChoices(z?: ZapretConfig) {
  general.value = z?.strategy ?? AUTO
  youtube.value = z?.youtube ?? AUTO
  quic.value = z?.quic ?? AUTO
  discord.value = z?.discord ?? AUTO
  video.value = z?.video ?? AUTO
  reserve.value = z?.vpn_fallback ?? false
  mode.value = z?.acceleration?.mode ?? 'stock'
  if (z?.acceleration?.mode === 'manual') packets.value = z.acceleration.packets
}
watch(() => config.value?.zapret, syncChoices)
const GENERAL_STRATEGIES = computed(generalStrategies)
const YOUTUBE_STRATEGIES = computed(youtubeStrategies)
const QUIC_STRATEGIES = computed(quicStrategies)
const picked = computed(() => pickedByTest(config.value?.zapret, test.value))
const pickedWhen = computed(() => when(test.value?.finished ?? test.value?.started))
const savingZapret = ref(false)
async function chooseStrategy() {
  const z: ZapretConfig = {
    ...(mode.value === 'compatible' ? { acceleration: { mode: 'compatible' as const } }
      : mode.value === 'manual' ? { acceleration: { mode: 'manual' as const, packets: packets.value } } : {}),
    ...(discord.value !== AUTO ? { discord: discord.value } : {}),
    ...(video.value !== AUTO ? { video: video.value } : {}),
    ...(reserve.value ? { vpn_fallback: true } : {}),
    strategy: general.value, youtube: youtube.value, ...(quic.value !== AUTO ? { quic: quic.value } : {}) }
  const cur = config.value?.zapret
  const sameMode = (cur?.acceleration?.mode ?? 'stock') === mode.value &&
    (cur?.acceleration?.mode !== 'manual' || cur.acceleration.packets === packets.value)
  if (sameMode && (cur?.discord ?? AUTO) === discord.value && (cur?.video ?? AUTO) === video.value &&
    !!cur?.vpn_fallback === reserve.value && (cur?.strategy ?? AUTO) === z.strategy && (cur?.youtube ?? AUTO) === z.youtube && (cur?.quic ?? AUTO) === (z.quic ?? AUTO)) return
  savingZapret.value = true
  const ok = await saveNow(() => saveZapret(z))
  savingZapret.value = false
  if (!ok) syncChoices(config.value?.zapret)
  else if (!sameMode) {
    ecmStatus.value = ''
    clearTimeout(ecmRefresh)
    if (!unmounted) ecmRefresh = window.setTimeout(() => void readTest(), 7000)
  }
}
const strategyLocked = computed(() => running.value || savingZapret.value || saveStatus.tone === 'saving')
function resetAuto() {
  discord.value = AUTO
  video.value = AUTO
  general.value = AUTO
  youtube.value = AUTO
  quic.value = AUTO
  void chooseStrategy()
}
const isAuto = computed(() => video.value === AUTO && discord.value === AUTO && general.value === AUTO && youtube.value === AUTO && quic.value === AUTO)

// ---- автопроверка по расписанию ----
const CHECKS = computed(() => [{ value: 'off' as const, label: t('Выключена') }, { value: 'daily' as const, label: t('Раз в сутки') }, { value: 'weekly' as const, label: t('Раз в неделю') }])
const check = ref<ZapretCheck>(config.value?.schedule?.zapret_check ?? 'off')
watch(() => config.value?.schedule?.zapret_check, (v) => { check.value = v ?? 'off' })
watch(check, async (v) => {
  const c = config.value
  if (!c || (c.schedule?.zapret_check ?? 'off') === v) return
  const ok = await saveNow(() => save({ ...c, schedule: { ...c.schedule, zapret_check: v } }, ''))
  if (!ok) check.value = config.value?.schedule?.zapret_check ?? 'off'
})

onMounted(() => {
  void readTest()
  refresh = window.setInterval(() => { if (!poll) void readTest() }, 30000)
})
onBeforeUnmount(() => { unmounted = true; clearTimeout(ecmRefresh); clearInterval(poll); clearInterval(refresh); poll = undefined })
</script>

<template>
  <section class="sect" aria-label="Zapret">
    <div class="card state">
      <span :class="['led', 'led--lg', `led--${stateTone}`]" aria-hidden="true" />
      <div class="state__text">
        <h2 class="state__title">{{ stateText }}</h2>
        <p class="state__detail">{{ stateDetail }}</p>
      </div>
      <Button :label="t('Что обходить')" severity="secondary" variant="outlined" class="state__act" @click="emit('navigate', 'sites')" />
    </div>

    <div class="card">
      <div>
        <h2 class="card__title">{{ t('Аппаратное ускорение') }}</h2>
        <p class="card__sub">{{ t('На прошивке 1.1.41 можно дать Zapret обработать первые пакеты до ускорения. Это влияет на все новые соединения и может увеличить нагрузку на роутер.') }}</p>
      </div>
      <div class="pick">
        <div class="field">
          <label for="zapret-acceleration" class="field__label">{{ t('Режим ускорения') }}</label>
          <Select v-model="mode" input-id="zapret-acceleration" :options="accelerationModes" option-label="label"
            option-value="id" class="pick__select" :disabled="strategyLocked" @change="chooseStrategy" />
        </div>
        <div v-if="mode === 'manual'" class="field">
          <label for="zapret-packets" class="field__label">{{ t('Пакетов до ускорения (2–64)') }}</label>
          <Select v-model="packets" input-id="zapret-packets" :options="packetOptions" class="pick__select"
            :disabled="strategyLocked" @change="chooseStrategy" />
        </div>
      </div>
      <p class="field__hint" role="status">{{ accelerationHint }}</p>
    </div>

    <div class="card">
      <div class="card__head">
        <div>
          <h2 class="card__title">{{ t('Способ обхода блокировок') }}</h2>
          <p class="card__sub">{{ t('Автоматический режим перебирает готовые способы сам. Если сайты всё равно тормозят — подберите способ под ваш интернет или выберите вручную') }}</p>
        </div>
        <Button v-if="!isAuto" :label="t('Вернуть автоматический')" severity="secondary" variant="text" :disabled="strategyLocked" @click="resetAuto" />
      </div>
      <div class="pick">
        <div class="field">
          <label for="zapret-general" class="field__label">{{ t('Для всех сайтов') }}</label>
          <Select v-model="general" input-id="zapret-general" :options="GENERAL_STRATEGIES" option-label="label" option-value="id"
            :disabled="strategyLocked" scroll-height="22rem" class="pick__select" @change="chooseStrategy">
            <template #option="{ option }">
              <span class="opt"><span class="opt__label">{{ option.label }}</span><span class="opt__desc">{{ option.desc }}</span></span>
            </template>
          </Select>
          <span class="field__hint">{{ picked.general ? t('Подобран автоматически {when}. ', { when: pickedWhen }) : '' }}{{ GENERAL_STRATEGIES.find((s) => s.id === general)?.desc }}</span>
        </div>
        <div class="field">
          <label for="zapret-youtube" class="field__label">{{ t('Для YouTube') }}</label>
          <Select v-model="youtube" input-id="zapret-youtube" :options="YOUTUBE_STRATEGIES" option-label="label" option-value="id"
            :disabled="strategyLocked" scroll-height="22rem" class="pick__select" @change="chooseStrategy">
            <template #option="{ option }">
              <span class="opt"><span class="opt__label">{{ option.label }}</span><span class="opt__desc">{{ option.desc }}</span></span>
            </template>
          </Select>
          <span class="field__hint">{{ picked.youtube ? t('Подобран автоматически {when}. ', { when: pickedWhen }) : '' }}{{ YOUTUBE_STRATEGIES.find((s) => s.id === youtube)?.desc }}</span>
        </div>
        <div class="field">
          <label for="zapret-discord" class="field__label">{{ t('Для Discord') }}</label>
          <Select v-model="discord" input-id="zapret-discord" :options="DISCORD_STRATEGIES" option-label="label" option-value="id"
            :disabled="strategyLocked" scroll-height="22rem" class="pick__select" @change="chooseStrategy">
            <template #option="{ option }">
              <span class="opt"><span class="opt__label">{{ option.label }}</span><span class="opt__desc">{{ option.desc }}</span></span>
            </template>
          </Select>
          <span class="field__hint">{{ DISCORD_STRATEGIES.find((s) => s.id === discord)?.desc }}</span>
        </div>
        <div class="field">
          <label for="zapret-video" class="field__label">{{ t('Для видео Google Video') }}</label>
          <Select v-model="video" input-id="zapret-video" :options="VIDEO_STRATEGIES" option-label="label" option-value="id"
            :disabled="strategyLocked" scroll-height="22rem" class="pick__select" @change="chooseStrategy">
            <template #option="{ option }">
              <span class="opt"><span class="opt__label">{{ option.label }}</span><span class="opt__desc">{{ option.desc }}</span></span>
            </template>
          </Select>
          <span class="field__hint">{{ VIDEO_STRATEGIES.find((s) => s.id === video)?.desc }}</span>
        </div>
        <div class="field">
          <label for="zapret-quic" class="field__label">{{ t('Для YouTube по QUIC') }}</label>
          <Select v-model="quic" input-id="zapret-quic" :options="QUIC_STRATEGIES" option-label="label" option-value="id"
            :disabled="strategyLocked" scroll-height="22rem" class="pick__select" @change="chooseStrategy">
            <template #option="{ option }">
              <span class="opt"><span class="opt__label">{{ option.label }}</span><span class="opt__desc">{{ option.desc }}</span></span>
            </template>
          </Select>
          <span class="field__hint">{{ QUIC_STRATEGIES.find((s) => s.id === quic)?.desc }}</span>
        </div>
      </div>
    </div>

    <div class="card">
      <div>
        <h2 class="card__title">{{ t('Подбор способа') }}</h2>
        <p class="card__sub">{{ t('Роутер сам проверит способы на YouTube, Discord и других сайтах и применит лучший — только если он лучше, чем сейчас. Займёт несколько минут, интернет при этом работает') }}</p>
      </div>
      <template v-if="used && !idle">
        <div v-if="running" class="zapret__run" aria-live="polite">
          <div class="bar" role="progressbar" :aria-label="t('Подбор способа')" :aria-valuenow="progress ?? undefined" aria-valuemin="0" aria-valuemax="100">
            <span :class="['bar__fill', { 'bar__fill--wait': progress === null }]" :style="progress !== null ? { width: `${progress}%` } : undefined" />
          </div>
          <span class="hint">{{ test && zapretProgress(test) }}</span>
        </div>
        <Button v-else :label="t('Подобрать способ')" class="self-start" @click="startTest()" />
        <div v-if="test?.checks && !running && test.state === 'done'" class="zapret__result">
          <div v-for="(row, key) in test.checks" :key="key">
            <strong>{{ labels[key] ?? key }} · </strong>
            <span v-if="key === 'discordReadyMs'">{{ row }} ms</span>
            <span v-else-if="typeof row === 'number'">{{ row ? '✓' : '✗' }}</span>
            <span v-else>{{ row ? t('Успешно {n} из {total}, без обхода {control}', { n: row.opened, total: row.total, control: row.control }) : t('Нет данных для проверки') }}</span>
          </div>
        </div>
        <div v-if="result && !running" :class="['zapret__result', { 'zapret__result--bad': test?.state === 'failed' }]">
          <strong v-if="result.summary">{{ result.summary }}</strong>
          <span>{{ result.message }}</span>
          <span class="muted">{{ t('Подбор от {when}', { when: when(test?.finished ?? test?.started) }) }}</span>
        </div>
        <Message v-if="testError" severity="error" :closable="false">{{ testError }}</Message>
      </template>
      <p v-else class="hint">{{ idle ?? t('Подбирать не на чем: обход блокировок сейчас не используется') }}</p>

      <div class="zapret__check">
        <span class="setrow__text">
          <label class="setrow__title" for="zapret-reserve">{{ t('Резерв через VPN') }}</label>
          <span class="setrow__desc">{{ t('Для Discord и YouTube с отметкой Zapret. Проверка каждые 3 минуты. После двух сбоев домены переходят на основной VPN, после двух успешных проверок возвращаются.') }}</span>
          <span v-if="fallback.length" class="field__hint">{{ t('Сейчас через VPN') }} · {{ fallback.map(k => labels[k]).join(', ') }}</span>
        </span>
        <input id="zapret-reserve" v-model="reserve" type="checkbox" :disabled="strategyLocked || (!reserve && !config?.profiles.length)" @change="chooseStrategy" />
      </div>
      <div class="zapret__check">
        <span class="setrow__text">
          <span class="setrow__title">{{ t('Каталог способов') }} {{ catalog }}</span>
          <span class="setrow__desc">{{ t('Обновляется отдельно от приложения. Роутер проверяет подпись каталога.') }}</span>
        </span>
        <Button :label="t('Обновить каталог')" severity="secondary" variant="outlined" :disabled="strategyLocked" @click="startTest('catalog')" />
      </div>
      <div class="zapret__check">
        <span class="setrow__text">
          <span class="setrow__title">{{ t('Автопроверка способа') }}</span>
          <span class="setrow__desc">{{ t('Роутер сам повторяет подбор по расписанию: если действующий способ перестал помогать, найдёт новый, а если новый хуже — оставит прежний') }}</span>
        </span>
        <Segmented v-model="check" :options="CHECKS" :label="t('Автопроверка способа')" name="zapret-check" />
      </div>
    </div>
  </section>
</template>
