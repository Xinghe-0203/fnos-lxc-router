import { createApp, reactive, ref, computed, nextTick, shallowRef } from 'vue'
import { render as renderArchives } from './Archives.html'
import { render } from './App.html'
import { render as renderLxc } from './LxcPanel.html'

const Archives = {
  render: renderArchives, props: ['model', 'ops'],
  setup(props) {
    const sums = reactive({})
    const loading = reactive({})
    async function digest(kind, item) {
      if (sums[item.version]?.loading) return
      sums[item.version] = { loading: true }
      try {
        sums[item.version] = { value: await props.ops.digest(kind, item) }
      } catch (err) {
        sums[item.version] = { error: err.message }
      }
    }
    async function page(kind, number) {
      if (loading[kind]) return
      loading[kind] = true
      try {
        await props.ops.changePage(kind, number)
      } catch (err) {
        props.ops.error(err.message)
      } finally {
        loading[kind] = false
      }
    }
    return { mode: ref(''), sums, digest, page, loading }
  }
}

const LxcPanel = {
  render: renderLxc,
  props: ['model', 'ops', 'pending', 'jobs'],
  setup(props) {
    const dialog = ref(null)
    const selected = shallowRef(null)
    const draft = ref({})
    const mode = ref('')
    const artifact = ref('')
    const failure = ref('')
    const saving = ref(false)
    const busy = id => props.pending.find(op => op.target === id) ||
      props.jobs.find(j => j.target === id && j.status === 'running')
    const titles = { configure:'编辑容器配置', limits:'写入资源配额', install:'安装 OpenClash', restore:'恢复快照' }
    const actions = { configure:'保存配置', limits:'确认写入', install:'开始安装', restore:'恢复并覆盖当前容器' }
    const snapshots = shallowRef(null)
    const choice = ref('')
    const selection = shallowRef(null)
    const reading = ref('')
    let request = 0
    const readPage = async number => {
      const ticket = ++request
      reading.value = '正在读取快照…'
      failure.value = choice.value = ''
      selection.value = snapshots.value = null
      try {
        const result = await props.ops.archivePage('snapshots', number, selected.value.config.id)
        if (ticket === request) snapshots.value = result
      } catch (err) {
        if (ticket === request) failure.value = err.message
      } finally {
        if (ticket === request) reading.value = ''
      }
    }
    const chooseSnapshot = async name => {
      const ticket = ++request
      choice.value = name
      selection.value = null
      failure.value = ''
      const item = snapshots.value?.items.find(a => a.name === name)
      if (!item) { reading.value = ''; return }
      reading.value = '正在核对所选快照的 SHA-256…'
      try {
        const sha256 = await props.ops.digest('snapshots', item)
        if (ticket === request) selection.value = { snapshot: name, sha256 }
      } catch (err) {
        if (ticket === request) failure.value = err.message
      } finally {
        if (ticket === request) reading.value = ''
      }
    }
    const dismiss = () => { ++request; selection.value = snapshots.value = null; reading.value = '' }
    const labels = { running: '运行中', stopped: '已关机', starting: '启动中', stopping: '关机中' }
    const installed = row => row.openClash === 'installed'
    const open = async (row, purpose) => {
      if (busy(row.config.id)) return
      const c = row.config
      selected.value = row
      mode.value = purpose
      failure.value = ''
      artifact.value = props.model.packages[0]?.id || ''
      draft.value = {
        revision: row.revision, name: c.name, bridge: c.bridge, memoryMiB: c.memoryMiB,
        vcpus: c.vcpus, addressMode: c.addressMode, address: c.address || '',
        gateway: c.gateway || '', dns: (c.dns || []).join(', ')
      }
      await nextTick()
      dialog.value.showModal()
      if (purpose === 'restore') await readPage(1)
    }
    const submit = async () => {
      if (saving.value || reading.value || busy(selected.value.config.id)) return
      const row = selected.value
      const edit = mode.value === 'configure' || mode.value === 'limits'
      const restoring = mode.value === 'restore'
      if (restoring && !selection.value) return
      const data = edit ? { ...draft.value } : restoring ? selection.value : { artifactId: artifact.value }
      if (mode.value === 'limits') data.applyLimits = true
      if (edit) {
        if (data.addressMode === 'dhcp') {
          delete data.address
          delete data.gateway
          delete data.dns
        } else data.dns = data.dns.split(/[,，]/).map(s => s.trim()).filter(Boolean)
      }
      saving.value = true
      failure.value = ''
      try {
        await props.ops.submit(row, edit ? 'configure' : mode.value, data, () => dialog.value?.close())
      } catch (err) {
        failure.value = err.message
        props.ops.error(err.message)
      } finally {
        saving.value = false
      }
    }
    const facts = row => {
      const c = row.config
      const dhcp = c.addressMode === 'dhcp'
      const ips = (row.addresses || []).filter(a => !a.includes(':'))
      const lan = dhcp && ips.includes(row.lanIPv4) ? row.lanIPv4 : ''
      const others = ips.filter(ip => ip !== lan)
      return [
        ['实际 IPv4', (dhcp ? lan : ips.join('、')) || (row.state === 'running' ? '未获取' : '')],
        ['配置 IPv4', dhcp ? '上游 DHCP' : c.address],
        ['上游网关', dhcp ? (lan && row.gateway) : c.gateway], ['DNS', dhcp ? '由 DHCP 分配' : c.dns?.join('、')],
        ...(dhcp && others.length ? [[lan ? '其他 IPv4' : '未确认的地址', others.join('、')]] : []),
        ['内存上限', c.memoryMiB + ' MiB'], ['CPU 配额', c.vcpus + ' 核'],
        ['目标网桥', c.bridge], ['MAC', c.mac],
        ['OVS 端口 / 链路', row.ovsPort > 0 ? row.ovsPort + ' / ' + (row.ovsLink || '未知') : '未接入'],
        ['宿主 veth', row.veth]
      ]
    }
    return { dialog, selected, draft, mode, artifact, failure, saving, busy, labels, installed, open, submit, facts,
      titles, actions, snapshots, choice, selection, reading, readPage, chooseSnapshot, dismiss }
  }
}

export function mount(ops) {
  let serial = 0, timer, ticker
  const pending = ref([]), history = ref([]), jobs = shallowRef([]), containers = shallowRef(null)
  const now = ref(Date.now()), section = ref('overview')
  const addresses = shallowRef([]), archives = shallowRef(null)
  const message = reactive({ text: '', bad: false })
  const begin = (text, target = '') => {
    const id = ++serial
    now.value = Date.now()
    pending.value.push({ id, text, target, start: now.value })
    if (!ticker) ticker = setInterval(() => now.value = Date.now(), 1000)
    return () => {
      pending.value = pending.value.filter(p => p.id !== id)
      if (!pending.value.length) { clearInterval(ticker); ticker = null }
    }
  }
  function notify(text, bad = false) {
    clearTimeout(timer)
    Object.assign(message, { text, bad })
    if (!text) return
    history.value.unshift({ id: ++serial, text, bad, time: new Date().toLocaleTimeString('zh-CN',{hour12:false}) })
    history.value.length = Math.min(20, history.value.length)
    if (!bad) timer = setTimeout(() => message.text = '', 6500)
  }
  function reset() {
    clearInterval(ticker)
    ticker = null
    pending.value = []
    history.value = []
    jobs.value = []
    containers.value = null
    archives.value = null
    addresses.value = []
    notify('')
  }
  const display = ref(null)
  const theme = ref('auto'), opaque = ref(false), forceSolid = ref(false)
  const storeKey = 'fnos-router.display'
  try {
    const saved = JSON.parse(localStorage.getItem(storeKey))
    if (['auto','dark','light'].includes(saved?.theme)) theme.value = saved.theme
    opaque.value = saved?.opaque === true
  } catch {}
  const dark = matchMedia('(prefers-color-scheme: dark)')
  const solid = matchMedia('(prefers-reduced-transparency: reduce), (prefers-contrast: more), (forced-colors: active)')
  function apply() {
    document.documentElement.dataset.theme = theme.value === 'auto' ? (dark.matches ? 'dark' : 'light') : theme.value
    document.documentElement.toggleAttribute('data-opaque', opaque.value)
    forceSolid.value = solid.matches
  }
  function choose() {
    apply()
    try { localStorage.setItem(storeKey, JSON.stringify({theme:theme.value,opaque:opaque.value})) } catch {}
  }
  apply()
  solid.addEventListener('change',apply)
  dark.addEventListener('change',apply)
  const app = createApp({
    render, components: { LxcPanel, Archives },
    setup: () => ({
      pending, history, jobs, containers, addresses, archives, section, message, ops,
      display, theme, opaque, forceSolid, choose,
      titles: { overview:'运行概览', network:'实例与网络', dependencies:'依赖', migration:'迁移' },
      age: op => Math.max(0, Math.floor((now.value - op.start) / 1000)),
      running: computed(() => jobs.value.filter(j => j.status === 'running').length),
      modalText: computed(() => message.bad ? message.text : pending.value.at(-1)?.text || message.text),
      navigate(event) {
        const tab = event.target.closest('[data-target]')
        if (tab) ops.go(tab.dataset.target)
      },
      refresh: ops.refresh
    })
  })
  app.mount('#app')
  return { begin, notify, reset, jobs, containers, addresses, archives, pending,
    go(name) { section.value = name; nextTick(() => document.getElementById('title')?.focus({preventScroll:true})) }
  }
}
