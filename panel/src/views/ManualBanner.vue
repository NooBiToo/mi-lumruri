<script setup lang="ts">
// «Настройки изменены вручную» или «не проходят проверку»: простой экран не может их показать, предлагаем привести
// к простому виду. `broken` — сохранённые настройки не разобрать вовсе (например, от другой версии): простые
// собираются с нуля, сервер VPN придётся вставить заново.
import { computed, ref } from 'vue'
import Button from 'primevue/button'
import Message from 'primevue/message'
import { useConfirm } from 'primevue/useconfirm'
import { build, config, configIssues, knownDevicesNow, loadAll, recoveryBase, save } from '../store'
import { defaultSimple, hasServer } from '../simple'
import { t } from '../i18n'

const props = defineProps<{ reason: string; broken?: boolean }>()
const confirm = useConfirm()
const busy = ref(false)
const error = ref<string | null>(null)
const invalid = computed(() => props.broken || configIssues.value.length > 0)
const base = () => recoveryBase(props.broken ? null : config.value, configIssues.value)
const keepsServer = computed(() => hasServer(base().profiles[0]))

function ask() {
  confirm.require({
    header: t('Привести к простому виду?'),
    message: (invalid.value ? t('Сохранённые настройки будут заменены простыми: все устройства, сайты пока не выбраны.') : t('Настройки, сделанные вручную, будут заменены простыми: все устройства, сайты пока не выбраны.'))
      + ' ' + (keepsServer.value ? t('Сервер VPN сохранится.') : t('Сервер VPN придётся вставить заново на экране «Сервер».'))
      + ' ' + t('Затем отметьте нужные сайты заново.'),
    acceptLabel: t('Привести к простому виду'), rejectLabel: t('Отмена'),
    acceptProps: { severity: 'danger' }, rejectProps: { severity: 'secondary', variant: 'text' },
    accept: () => void reset(),
  })
}

async function reset() {
  const next = build(defaultSimple(), knownDevicesNow(), base())
  if (typeof next === 'string') { error.value = next; return }
  busy.value = true
  try {
    const r = await save(next)
    if (r.ok && props.broken) await loadAll()
  } finally { busy.value = false }
}
</script>

<template>
  <div class="manual">
    <h2 class="manual__title">{{ broken ? t('Настройки на роутере не читаются') : invalid ? t('Настройки не проходят проверку') : t('Настройки изменены вручную') }}</h2>
    <p v-if="broken">{{ t('Панель не может разобрать сохранённые настройки ({reason}). Их можно заменить простыми.', { reason }) }}</p>
    <p v-else-if="invalid">{{ t('Панель не может их показать ({reason}).', { reason }) }}</p>
    <p v-else>{{ t('Их меняли не в этой панели, поэтому здесь их не показать ({reason}).', { reason }) }}</p>
    <p class="muted">{{ t('Пока вы ничего не меняете, роутер продолжает работать по последним применённым настройкам.') }}</p>
    <Message v-if="error" severity="error" :closable="false">{{ error }}</Message>
    <Button :label="t('Привести к простому виду')" severity="secondary" variant="outlined" class="self-start" :loading="busy" @click="ask" />
  </div>
</template>
