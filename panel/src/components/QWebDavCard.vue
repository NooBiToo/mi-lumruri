<script setup lang="ts">
import { computed, ref } from 'vue'
import Button from 'primevue/button'
import InputText from 'primevue/inputtext'
import Message from 'primevue/message'
import { manage, type WebDavInfo } from '../api'
import { t } from '../i18n'
import { notify } from '../store'

const props = defineProps<{ settings: WebDavInfo | null }>()
const emit = defineEmits<{ saved: [] }>()
const isOpen = ref(false)
const isBusy = ref(false)
const error = ref('')
const url = ref('')
const ip = ref('')
const user = ref('')
const password = ref('')
const canReuse = computed(() => props.settings?.url === url.value && props.settings.ip === ip.value && props.settings.user === user.value)

function toggle() {
  isOpen.value = !isOpen.value
  url.value = props.settings?.url ?? ''
  ip.value = props.settings?.ip ?? ''
  user.value = props.settings?.user ?? ''
  password.value = ''
  error.value = ''
}

async function save(disconnect = false) {
  if (isBusy.value) return
  isBusy.value = true
  error.value = ''
  try {
    const result = await manage.saveWebDav(disconnect ? null : {
      url: url.value, ip: ip.value, user: user.value, password: password.value,
    })
    if (result.status !== 200) {
      error.value = result.body.error?.message || t('Не получилось')
      return
    }
    toggle()
    notify.show('success', disconnect ? t('WebDAV отключён') : t('WebDAV проверен и подключён'))
    emit('saved')
  } catch {
    error.value = t('Не получилось')
  } finally {
    isBusy.value = false
  }
}
</script>

<template>
  <div class="card">
    <div class="card__head">
      <div class="dav__title">
        <h2 class="card__title">{{ t('Сетевой диск WebDAV') }}</h2>
        <p class="card__sub">{{ settings?.url ?? t('Храните модули и журнал в отдельной папке на сервере.') }}</p>
      </div>
      <Button :label="isOpen ? t('Отмена') : settings ? t('Настроить WebDAV') : t('Подключить WebDAV')" size="small"
        severity="secondary" :aria-expanded="isOpen" :disabled="isBusy" @click="toggle" />
    </div>
    <form v-if="isOpen" class="dav" @submit.prevent="save()">
      <label class="field dav__wide">
        <span class="field__label">{{ t('HTTPS-адрес папки') }}</span>
        <InputText v-model.trim="url" type="url" required placeholder="https://nas.example.org/router" autocomplete="off" />
      </label>
      <label class="field dav__wide">
        <span class="field__label">{{ t('Локальный IPv4 для подключения без DNS (необязательно)') }}</span>
        <InputText v-model.trim="ip" placeholder="192.168.1.10" autocomplete="off" />
      </label>
      <label class="field">
        <span class="field__label">{{ t('Логин WebDAV') }}</span>
        <InputText v-model="user" required autocomplete="off" />
      </label>
      <label class="field">
        <span class="field__label">{{ t('Пароль WebDAV') }}</span>
        <InputText v-model="password" type="password" :required="!canReuse" autocomplete="new-password" :placeholder="canReuse ? t('Сохранён') : ''" />
      </label>
      <p class="hint dav__wide">{{ t('Папка должна существовать. Роутер запишет, переименует, прочитает и удалит тестовый файл.') }}</p>
      <Message v-if="error" class="dav__wide" severity="error" :closable="false">{{ error }}</Message>
      <div class="dav__actions dav__wide">
        <Button type="submit" :label="t('Проверить и сохранить')" :loading="isBusy" />
        <Button v-if="settings" type="button" :label="t('Отключить WebDAV')" severity="danger" variant="text" :disabled="isBusy" @click="save(true)" />
      </div>
    </form>
  </div>
</template>

<style scoped>
.dav { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(min(100%, 16rem), 1fr)); }
.dav__wide { grid-column: 1 / -1; }
.dav__title { min-width: 0; overflow-wrap: anywhere; }
.dav__actions { display: flex; flex-wrap: wrap; gap: 0.5rem; }
.dav input { min-width: 0; width: 100%; }
</style>
