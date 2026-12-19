'use strict'
const $ = (s) => document.querySelector(s)
const $$ = (s) => [...document.querySelectorAll(s)]
// Only display choices use persistent storage. The separate one-shot review
// can submit only with a per-tab lookup (see review.js).
function setupDisplay() {
  const themes = $$('#appearance [name=theme]')
  const opaque = $('#opaque')
  const dark = matchMedia('(prefers-color-scheme: dark)')
  const solid = matchMedia('(prefers-reduced-transparency: reduce), (prefers-contrast: more), (forced-colors: active)')
  const storageKey = 'fnos-router.display'
  let choice = 'auto', reduce = false
  try {
    const saved = JSON.parse(localStorage.getItem(storageKey))
    if (themes.some((el) => el.value === saved?.theme)) choice = saved.theme
    reduce = saved?.opaque === true
  } catch {}
  const apply = () => {
    document.documentElement.dataset.theme = choice === 'auto' ? (dark.matches ? 'dark' : 'light') : choice
    document.documentElement.toggleAttribute('data-opaque', reduce)
    themes.forEach((el) => { el.checked = el.value === choice })
    opaque.checked = solid.matches || reduce
    opaque.disabled = solid.matches
  }
  apply()
  dark.addEventListener('change', apply)
  solid.addEventListener('change', apply)
  $('#display').addEventListener('click', () => $('#appearance').showModal())
  $('#appearance').addEventListener('change', ({ target }) => {
    if (target === opaque) reduce = opaque.checked
    else if (themes.includes(target)) choice = target.value
    apply()
    try {
      localStorage.setItem(storageKey, JSON.stringify({ theme: choice, opaque: reduce }))
    } catch {}
  })
}
setupDisplay()
let key = ''
let authMode = 'key'
let session = 0
let info = {}
let bridges = []
let entries = []
const jobs = new Map()
const network = networkView(node)
const review = localReview({ $, api, fresh: () =>
  !!key && !!snapshot?.review && !snapshot.stale && !snapshot.outdated && snapshotAge() < 2 * minute
})
const transfers = transferView({ node, item, button, fetchAuth, notice, stale: () => !snapshot || snapshot.stale })
const stateLabel = {
  running: '运行中',
  stopped: '已关机',
  stopping: '关机中',
  unknown: '未确认',
  paused: '暂停',
  saved: '已保存状态'
}
function node(tag, text, className) {
  const el = document.createElement(tag)
  if (text != null) el.textContent = text
  if (className) el.className = className
  return el
}
function notice(message, bad = false) {
  const el = $('#modal').open ? $('#modalNotice') : $('#notice')
  el.textContent = message
  el.hidden = !message
  el.classList.toggle('error', bad)
  if (message && bad) el.scrollIntoView({ block: 'nearest' })
}
function button(text, listener, style = 'quiet') {
  const el = node('button', text, style)
  el.type = 'button'
  el.addEventListener('click', async () => {
    if (el.hasAttribute('aria-busy')) return
    el.setAttribute('aria-busy', 'true')
    try {
      await listener()
    } catch (e) {
      notice(e.message, true)
    } finally {
      el.removeAttribute('aria-busy')
    }
  })
  return el
}
function item(title, detail, actions = []) {
  const root = node('div', null, 'item'),
    copy = node('div')
  copy.append(node('strong', title), node('div', detail, 'caption'))
  const group = node('div', null, 'actions')
  group.append(...actions)
  root.append(copy, group)
  return root
}
function go(section) {
  if (!key) return
  $('#title').textContent = sections[section]
  $('#trial-link').hidden = section === 'network'
  $('#auto-label').hidden = section !== 'overview'
  $('#title').focus({ preventScroll: true })
  window.scrollTo(0, 0)
  $$('[data-section]').forEach((el) => {
    el.hidden = el.dataset.section !== section
  })
  $$('.top [data-target]').forEach((el) => {
    if (el.dataset.target === section) el.setAttribute('aria-current', 'page')
    else el.removeAttribute('aria-current')
  })
  scheduleDashboard()
}
function apiURL(path) {
  return new URL('api/v1/' + path, document.baseURI)
}
// An expired fnOS gateway can return HTTP 200 with a plain-text login error.
// Discard non-API responses without showing their body or replaying a request.
function expireSession(response, reason, writing) {
  response.body?.cancel().catch(() => {})
  const message = reason + (writing || transfers.uploading ? '刚才的操作结果未确认，请核实状态，不要直接重复提交。' : '')
  if (authMode === 'none') {
    lock()
    $('#login-title').textContent = '飞牛管理员会话已失效'
    $('#key-note').textContent = reason + ' 请重新登录飞牛后重新打开本应用。'
    $('#loginform').hidden = true
    $('#key-help').hidden = true
  } else {
    lock()
    $('#key').focus({ preventScroll: true })
  }
  notice(message, true)
  throw new Error(message)
}
async function fetchAuth(path, options = {}, expected = 'application/json') {
  const current = session
  const h = new Headers(options.headers || {})
  if (authMode === 'key') h.set('Authorization', 'Bearer ' + key)
  h.set('Accept', expected)
  const response = await fetch(apiURL(path), {
    ...options,
    headers: h,
    credentials: 'same-origin',
    mode: 'same-origin',
    redirect: 'manual',
    cache: 'no-store'
  })
  if (current !== session) {
    response.body?.cancel().catch(() => {})
    throw new Error('面板已锁定，未使用之前的响应。')
  }
  const type = (response.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase()
  const writing = options.method === 'POST'
  if (response.status === 403)
    expireSession(response, '需要飞牛管理员权限。请用管理员账户重新登录飞牛后打开应用。', writing)
  if (response.status === 401 && type === 'application/json')
    expireSession(response, authMode === 'none' ? '飞牛管理员身份未确认。' : '管理密钥无效。请核对应用的独立密钥后重新解锁。', writing)
  if (response.type === 'opaqueredirect' || response.status === 401 ||
      (response.ok && ['text/plain', 'text/html', 'application/xhtml+xml'].includes(type)))
    expireSession(response, '飞牛网关没有返回应用数据。请重新登录飞牛，从应用中心打开旁路由。', writing)
  if (!response.ok) {
    let reason = '请求未完成（' + response.status + '）'
    if (type === 'application/json') {
      try {
        const message = (await response.json()).error
        if (typeof message === 'string' && message && !message.includes(key)) reason = message
      } catch {}
    }
    throw new Error(reason)
  }
  if (type !== expected) {
    response.body?.cancel().catch(() => {})
    throw new Error('响应类型不符合预期，请检查飞牛登录状态和应用服务。')
  }
  return response
}
async function api(path, options = {}) {
  const current = session
  const response = await fetchAuth(path, options)
  try {
    const data = await response.json()
    if (current !== session) throw new Error('面板已锁定，未使用之前的响应。')
    return data
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error('应用响应不完整，请核实状态后再操作。')
    throw error
  }
}
// Bound read-only probes. Never replay a mutation when a response is lost.
async function query(path, timeout = 20000) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeout)
  try {
    return await api(path, { signal: controller.signal })
  } catch (err) {
    if (controller.signal.aborted) throw new Error('查询超时，请刷新重试。')
    throw err
  } finally {
    clearTimeout(timer)
  }
}
function requireFreshLxc() {
  if (!snapshot?.lxcControl || snapshot.instanceError || snapshot.stale || snapshot.outdated || snapshotAge() >= 2 * minute)
    throw new Error('本机容器状态待核实，请关闭弹窗并刷新后再操作。')
}
function post(path, value = {}) {
  if (isLxc() && (path === 'instances' || path.startsWith('instances/') || path === 'lxc/snapshots/delete' || path === 'lxc/exports/delete'))
    requireFreshLxc()
  return api(path, {
    method: 'POST',
    body: JSON.stringify(value),
    headers: { 'Content-Type': 'application/json' }
  })
}
function onForm(selector, handler) {
  $(selector).addEventListener('submit', async (e) => {
    e.preventDefault()
    const current = session
    const form = e.currentTarget,
      submit = form.querySelector('button[type=submit]')
    if (submit.disabled) return
    const previewFocus = form.id === 'create' && isLxc() && submit.matches(':focus-visible')
    submit.disabled = true
    notice('')
    submit.setAttribute('aria-busy', 'true')
    try {
      await handler(new FormData(form))
    } catch (err) {
      if (current === session) notice(err.message, true)
    } finally {
      submit.removeAttribute('aria-busy')
      if (form.id === 'loginform' || (snapshot && !snapshot.stale)) submit.disabled = false
      if (form.id === 'create' && !$('#create-note').hidden) submit.disabled = true
      // The disabled submit button was not available to the dialog's native
      // focus restoration. Leave other controls and the lock screen alone.
      if (previewFocus && current === session && $('#modal').open) {
        $('#modal').addEventListener('close', ({ currentTarget }) => {
          const focused = document.activeElement
          if (current === session && (focused === document.body || currentTarget.contains(focused))) submit.focus()
        }, { once: true })
      }
    }
  })
}
function setChoices(el, values, label = '请选择') {
  const previous = el.value
  el.replaceChildren(new Option(label, ''))
  values.forEach(([v, t]) => el.add(new Option(t, v)))
  if (values.some(([v]) => v === previous)) el.value = previous
}
function isLxc() {
  return info.runtime === 'lxc'
}
function active() {
  return info.demo || info.live
}
function hasArchives(status = info) {
  return status.runtime === 'kvm' && (status.demo || status.live)
}
const sections = { overview: '运行概览', network: '实例与网络', dependencies: '依赖', migration: '迁移' }
let lastPlan,
  snapshot,
  generation = 0
const timeFormat = new Intl.DateTimeFormat('zh-CN', {
  hour12: false,
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit'
})
function duration(seconds) {
  if (!Number.isSafeInteger(seconds) || seconds < 0) return '未上报运行时间'
  const minutes = Math.floor(seconds / 60),
    hours = Math.floor(minutes / 60)
  if (hours >= 24) return Math.floor(hours / 24) + ' 天 ' + (hours % 24) + ' 小时'
  if (hours) return hours + ' 小时 ' + (minutes % 60) + ' 分'
  if (minutes) return minutes + ' 分 ' + (seconds % 60) + ' 秒'
  return seconds === 0 ? '不足 1 秒' : seconds + ' 秒'
}
function metric(selector, text, tone = '') {
  const el = $(selector)
  el.textContent = text
  el.className = tone
}
function facts(selector, rows) {
  $(selector).replaceChildren(...rows.flatMap(([k, v]) => [node('dt', k), node('dd', v)]))
}
// The bridge list is read after the host probe. An earlier OVS success
// cannot confirm that a bridge is still visible in this same refresh.
function currentChecks(report) {
  let checks = report?.checks || []
  // Native LXC does not use Incus; keep its two optional probes out of the
  // readiness summary and the check list.
  if (report?.backend === 'lxc') checks = checks.filter((c) => !c.id.startsWith('incus-'))
  if (bridges.length) return checks
  return checks.map((c) => c.id === 'ovs' && c.ok
    ? { ...c, ok: false, status: 'unknown', detail: '预检时网桥可见，随后未能核实。请刷新后再检查 OVS。' }
    : c)
}
function requiredChecks(checks) {
  const required = checks.filter((c) => !c.optional)
  const passed = required.filter((c) => c.ok)
  const missing = required.filter((c) => !c.ok && c.status !== 'unknown')
  const pending = required.length - missing.length - passed.length
  return { required, passed, missing, pending }
}
function readiness(checks, ready) {
  const { required, passed, missing, pending } = requiredChecks(checks)
  const ok = ready === true && passed.length === required.length
  $('.gauge').toggleAttribute('hidden', info.demo || !passed.length || (!ok && passed.length === required.length))
  $('#passed-arc').setAttribute('class', ok ? 'good' : missing.length ? 'info' : 'wait')
  $('#passed-arc').setAttribute('stroke-dasharray', (required.length ? 100 * passed.length / required.length : 0) + ' 100')
  $('#passed-arc').setAttribute('stroke-linecap', !passed.length ? 'butt' : 'round')
  if (info.demo) {
    metric('#readiness', '模拟数据', 'info')
    metric('#summary', '未检查真实宿主')
    metric('#verdict', '仅演示', 'badge')
  } else if (!required.length) {
    metric('#readiness', '未上报')
    metric('#summary', '没有必要项记录')
    metric('#verdict', '结果不完整', 'badge')
  } else {
    if (!passed.length) metric('#readiness', missing.length ? '未通过' : '待核实', missing.length ? 'bad' : 'wait')
    else {
      metric('#readiness', passed.length)
      $('#readiness').append(node('small', ' / ' + required.length + ' 项通过'))
    }
    metric(
      '#summary',
      pending === required.length ? pending + ' 项尚无结论' :
      [missing.length && '未通过 ' + missing.length, pending && '待核实 ' + pending]
        .filter(Boolean)
        .join(' · ') || (ok ? '仅检查必要条件' : '预检结果待核实')
    )
    metric(
      '#verdict',
      ok ? '必要项通过' : missing.length ? '预检未通过' : '待核实',
      'badge ' + (ok ? 'good' : missing.length ? 'bad' : 'wait')
    )
  }
  const groups = [
    ['原生 LXC 工具', ['lxc-start', 'lxc-stop', 'lxc-info', 'lxc-attach']],
    ['Incus 服务', ['incus-client', 'incus-api']],
    ['虚拟化支持', ['arch', 'kvm', 'libvirt', 'qemu']],
    ['命名空间与资源', ['userns', 'netns', 'cgroup2']],
    ['虚拟网卡与网桥', ['ovs', 'tun', 'veth']],
    ['内核转发能力', ['nf_tables', 'nft_tproxy', 'nft_socket']],
    ['Firewall4 与策略路由', ['nf_tables_inet', 'ip_multiple_tables', 'nf_conntrack', 'nft_ct',
      'nf_nat', 'nft_chain_nat', 'nft_redir', 'nft_fib_inet']],
    ['套接字诊断', ['inet_diag', 'tcp_diag', 'udp_diag', 'raw_diag']],
    ['模拟检查', ['demo']],
    ['其他检查', checks.map((c) => c.id)]
  ]
  const open = new Set($$('#checks details[open]').map((el) => el.dataset.group))
  const used = new Set(),
    rows = []
  for (const [title, ids] of groups) {
    const group = checks.filter((c) => ids.includes(c.id) && !used.has(c.id))
    if (!group.length) continue
    const optional = group.every((c) => c.optional),
      failed = group.some((c) => !c.ok && c.status !== 'unknown')
    const passed = group.every((c) => c.ok)
    const tone = optional ? '' : passed ? 'good' : failed ? 'bad' : 'wait'
    const label = passed ? '通过' : failed ? '未通过' : '待核实'
    const details = node('details'),
      summary = node('summary'),
      text = node('div', title)
    details.dataset.group = title
    details.dataset.ids = group.map((c) => c.id).join(' ')
    details.open = open.has(title) || info.demo
    const caption = node('div', null, 'caption ids')
    group.forEach((c, index) => {
      if (index) caption.append(' · ')
      caption.append(node('span', c.id))
    })
    text.append(caption)
    summary.append(text, node('span', (optional ? '可选 · ' : '') + label, 'result ' + tone))
    const evidence = node('div', null, 'evidence')
    for (const c of group) {
      used.add(c.id)
      const line = node('div', null, 'row')
      line.append(
        node('strong', c.id),
        node(
          'span',
          c.ok ? '通过' : c.status === 'unknown' ? '待核实' : '未通过',
          c.ok ? 'good' : c.status === 'unknown' ? 'wait' : 'bad'
        )
      )
      evidence.append(line, node('p', c.detail))
    }
    details.append(summary, evidence)
    rows.push(details)
  }
  $('#checks').replaceChildren(...(rows.length ? rows : [node('p', '未收到检查明细。')]))
}
function instanceName(c) {
  if (c.imported) return c.name + ' · 导入副本 ' + c.id
  return entries.some((other) => other.config.id !== c.id && other.config.name === c.name)
    ? c.name + ' · ' + c.id : c.name
}
function holdNote(c) {
  if (c.hold === 'network') return '等待复核网桥和 MAC'
  if (c.hold === 'firmware') return '含 EFI 固件状态，当前版本不支持启动'
  return c.hold ? '等待人工复核，不可启动' : ''
}
function renderAddresses() {
  const el = $('#addresses')
  const plans = entries
  if (!plans.length) {
    el.replaceChildren(
      node('p', snapshot.instanceError ? '无法读取实例列表，请重新刷新。' : '尚未创建实例。')
    )
    return
  }
  el.replaceChildren(
    ...plans.map(({ config: c, state, connected }) => {
      const box = node('div', null, 'address-row'),
        title = node('div', null, 'row'),
        dl = node('dl')
      const known = (isLxc() ? snapshot.lxcControl : active()) && !snapshot.instanceError && state && state !== 'unknown'
      const link = known ? (connected ? '网桥已接入' : '网桥未接入') : '网卡未确认'
      const status = isLxc()
        ? (known ? stateLabel[state] || '未确认' : '未确认') + ' · ' + link
        : (info.demo ? '模拟 · ' : '') + (known ? stateLabel[state] || '未确认' : '未确认') + ' · ' + link
      const name = isLxc() ? c?.name || 'LXC 容器' : instanceName(c)
      title.append(node('strong', name), node('span', status, 'tag'))
      const planned = c?.addressMode === 'dhcp' ? '上游 DHCP' : c?.address
      const row = plans.find((p) => p.config === c) || {}
      const actual = (row.addresses || []).filter((a) => !a.includes(':'))
      for (const [label, value] of [
        ['配置 IP', planned || '未配置'],
        ['实际 IP', actual.length ? actual.join('、') : '未获取'],
        ['MAC', c?.mac || '未记录'],
        [c?.hold ? '源网桥（未映射）' : '目标网桥',
          (c?.bridge || '未选择') + (row.ovsPort > 0 ? '（OVS 端口 ' + row.ovsPort + '，链路 ' + (row.ovsLink || '未知') + '）' : '')],
        ['虚拟网卡', row.veth || '未记录']
      ]) {
        const cell = node('div')
        cell.append(node('dt', label), node('dd', value))
        dl.append(cell)
      }
      box.append(title, dl)
      if (c?.hold) box.append(node('p', holdNote(c), 'wait'))
      return box
    })
  )
}
function completedExports() {
  return [...jobs.values()].filter((j) => j.kind === 'export' && j.status === 'done')
}
// The catalog only reports file presence. Neither the installer nor a
// healthy manager tells us what is installed or running inside a guest.
function cacheIssue() {
  if (info.demo) return '未核实'
  if (snapshot.outdated) return '待刷新'
  return snapshot.dependencyError ? '读取失败' : ''
}
function cacheLabel(file, withSize = false) {
  const issue = cacheIssue()
  if (issue) return issue
  if (file?.cached === false) return '未见缓存'
  if (file?.cached !== true) return '未上报'
  return ['已缓存', withSize && transfers.sizeLabel(file.size)].filter(Boolean).join(' · ')
}
function openClashCache() {
  const ipk = snapshot.files.get('openclash-ipk')?.cached
  const apk = snapshot.files.get('openclash-apk')?.cached
  if (typeof ipk !== 'boolean' || typeof apk !== 'boolean')
    return typeof ipk === 'boolean' || typeof apk === 'boolean' ? '部分未上报' : '未上报'
  if (ipk && apk) return 'IPK、APK'
  if (ipk || apk) return ipk ? '仅 IPK' : '仅 APK'
  return '未见缓存'
}
function archiveSummary(items) {
  if (!Array.isArray(items)) return '读取失败，请刷新'
  const size = items.reduce((sum, a) => sum + a.size, 0)
  return items.length ? items.length + ' 份 · ' + transfers.sizeLabel(size) : '暂无记录'
}
function spaceText(c) {
  if (!c || !Number.isSafeInteger(c.available) || c.available < 0) return '未核实'
  return c.available === 0 ? '0 B' : transfers.sizeLabel(c.available)
}
function spaceState(c, reserve) {
  if (!c || !(c.total > 0) || !Number.isSafeInteger(c.available) || c.available < 0 ||
      c.available > c.total || !(reserve > 0)) return 'unknown'
  if (c.available <= reserve) return 'blocked'
  return c.available < 2 * reserve || c.available / c.total < 0.15 ? 'low' : 'ok'
}
function renderStorage() {
  const data = snapshot.storage
  const box = node('section', null, 'volume-report')
  box.append(node('h2', '存储空间'))
  const cards = node('div', null, 'volume-grid')
  for (const [key, title] of [['instances', '容器实例'], ['exports', '导出备份'], ['snapshots', '本机快照'], ['app', '应用数据']]) {
    const c = data?.[key]
    const state = spaceState(c, data?.reserve)
    const card = node('div', null, 'volume-card')
    card.append(node('h3', title))
    if (state === 'unknown') card.append(node('p', '容量未核实', 'muted'))
    else {
      const tone = state === 'blocked' ? 'bad' : state === 'low' ? 'wait' : ''
      const meter = node('progress')
      meter.max = c.total
      meter.value = c.total - c.available
      meter.className = tone
      meter.setAttribute('aria-label', title + '所在磁盘已用及预留比例')
      card.append(node('strong', spaceText(c) + ' 可用', tone), meter,
        node('p', '总计 ' + transfers.sizeLabel(c.total) +
          (state === 'blocked' ? ' · 余量不足' : state === 'low' ? ' · 空间偏低' : ''), 'caption'))
    }
    cards.append(card)
  }
  box.append(cards, node('p', '按目录所在磁盘统计。同一磁盘的可用空间不能相加。' +
    (data?.reserve ? '大文件写入预留 ' + transfers.sizeLabel(data.reserve) + '，单份容器归档上限 ' + transfers.sizeLabel(data.maxArchive) + '。' : ''), 'caption'))
  return box
}
function fileState() {
  if (!snapshot) return
  const issue = cacheIssue()
  const rows = [
    [isLxc() ? 'rootfs 与系统盘' : '磁盘镜像缓存',
      issue || (snapshot.cached == null ? '未上报' : snapshot.cached + ' 个')],
    ['OpenClash 缓存', issue || openClashCache()],
    ['插件安装与运行', isLxc() && snapshot.lxcControl ? '面板可安装' : '未探测']
  ]
  if (hasArchives()) {
    const count = completedExports().length, index = snapshot.archives
    rows.push(['本次会话', count ? (info.demo ? '模拟 · ' : '') + count + ' 个导出包' : '未记录导出包'],
      ['服务端归档', index ? (index.truncated ? '仅列最近 ' : '已列出 ') + index.exports.length + ' 份' : '读取失败'])
  } else if (isLxc() && snapshot.lxcControl) {
    const a = snapshot.lxcArchives
    rows.push(['容器备份', archiveSummary(a?.exports)], ['本机快照', archiveSummary(a?.snapshots)],
      ['实例磁盘可用', spaceText(snapshot.storage?.instances)])
  } else rows.push(['整机迁移', isLxc() ? '未接入' : '只读预览未开放'])
  facts('#file-state', rows)
}
function lxcBackend(report) {
  return report?.backend === 'incus' ? 'Incus' : report?.backend === 'lxc' ? '原生 LXC' : '未核实'
}
function guestSummary() {
  const running = entries.filter((e) => e.state === 'running').length
  const unknown = entries.filter((e) => e.state === 'unknown' || !Object.hasOwn(stateLabel, e.state)).length
  if (unknown) return (running ? '运行 ' + running + ' · ' : '') + '待核实 ' + unknown
  return running + ' 个运行中'
}
// A host preflight, cached rootfs or KVM manifest cannot identify an LXC
// guest. Keep these readings separate from the editable network plan.
let guestTimer
function renderGuest() {
  clearTimeout(guestTimer)
  if (!snapshot) return
  if (!isLxc()) {
    metric('#guest', snapshot.instanceError ? '待确认' : String(entries.length))
    if (!snapshot.instanceError) $('#guest').append(node('small', ' 个已配置'))
    metric('#guest-note', snapshot.instanceError ? '实例状态不可用' :
      active() ? (info.demo ? '模拟 · ' : '') + guestSummary() : '未读取运行状态')
    return
  }
  const guest = snapshot.guest
  // The panel does not contact the guest. Account for time spent waiting
  // for every list too, using the start of the read phase as an upper bound.
  if (!info.demo && !snapshot.instanceError && !snapshot.stale && !snapshot.outdated &&
      guest?.source === 'operator-snapshot' && guest.reason === 'observed' &&
      ['running', 'stopped'].includes(guest.state) &&
      Number.isSafeInteger(guest.observedAtMs) && guest.observedAtMs > 0 &&
      Number.isSafeInteger(guest.checkedAtMs) && guest.checkedAtMs <= 8640000000000000 &&
      guest.checkedAtMs >= guest.observedAtMs && guest.checkedAtMs >= snapshot.sampled.server) {
    const remaining = 30000 - (guest.checkedAtMs - guest.observedAtMs) - Math.ceil(snapshotAge())
    if (remaining > 0) {
      metric('#guest', guest.state === 'running' ? '采样时运行' : '采样时关机', 'info')
      metric('#guest-note', '管理员快照 · 非实时 · ' + timeFormat.format(guest.observedAtMs))
      // This expiry is independent of optional 1-minute dashboard polling.
      guestTimer = setTimeout(renderGuest, remaining)
      return
    }
    metric('#guest', '未确认', 'wait')
    metric('#guest-note', '快照已过期，请重新采集')
    return
  }
  if (snapshot.lxcControl && !snapshot.instanceError && !info.demo) {
    const running = entries.filter((e) => e.state === 'running').length
    const stopped = entries.filter((e) => e.state === 'stopped').length
    const unknown = entries.length - running - stopped
    const old = snapshot.stale || snapshot.outdated
    metric('#guest', running + ' / ' + entries.length, old || unknown ? 'wait' : running ? 'good' : '')
    metric('#guest-note', (old ? '上次采集 · ' : '') + (entries.length
      ? '运行中 / 总数 · 已停止 ' + stopped + (unknown ? ' · 待核实 ' + unknown : '')
      : '尚未创建容器'))
    return
  }
  metric('#guest', info.demo ? '模拟' : '未确认', 'wait')
  const missing = guest?.source === 'none' && guest.state === 'unknown'
  metric('#guest-note',
    info.demo ? '不读取真实来宾' :
    snapshot.outdated || snapshot.stale ? '待刷新' :
    snapshot.instanceError ? '来宾状态读取失败' :
    missing && guest.reason === 'not-configured' ? '未配置来宾诊断' :
    missing && guest.reason === 'no-sample' ? '尚无管理员快照' :
    missing && guest.reason === 'untrusted' ? '无法核实快照来源' :
    missing && guest.reason === 'invalid-or-expired' ? '快照不匹配或已过期' :
    missing && guest.reason === 'standalone' ? '独立模式未采集来宾' : '缺少可信来宾状态')
}
function localBackendFacts(backend, expired) {
  if (backend?.scope !== 'local-preflight-only') return []
  const evidence = backend.evidence
  if (expired) return [['本机特权后端', '待刷新']]
  if (backend.state !== 'observed' || !['lxcInstalled', 'ovsInstalled', 'storageReady']
    .every((key) => typeof evidence?.[key] === 'boolean')) return [['本机特权后端', '未确认可用']]
  return [
    ['本机特权后端', '已响应（只读预检）'],
    ['LXC / OVS 程序', (evidence.lxcInstalled ? '可见' : '未核实') + ' / ' + (evidence.ovsInstalled ? '可见' : '未核实')],
    ['本机存储', evidence.storageReady ? '通过本次预检' : '未通过预检']
  ]
}
function overviewHost(expired = false) {
  const { report, demo, runtime } = info
  const kvmVisible = currentChecks(report).some((c) => c.id === 'kvm' && c.ok)
  const backend = isLxc() ? lxcBackend(report) : kvmVisible ? 'KVM 可见' : '未核实'
  facts('#host', [
    ['目标运行时', runtime.toUpperCase()],
    ['宿主后端', demo ? '模拟环境' : backend],
    ['处理器架构', report?.arch || '未上报'],
    ['Linux 内核', report?.kernel || '未上报'],
    ...localBackendFacts(info.localBackend, expired)
  ])
}
function overview() {
  const { report, demo, runtime, observedAt, managerUptimeSeconds } = info
  const { bridgeError, instanceError, dependencyError, cached } = snapshot
  const stamp = Date.parse(observedAt)
  metric('#observed', Number.isFinite(stamp) ? '采集于 ' + timeFormat.format(stamp) : '未提供采集时间')
  $('#observed').title = Number.isFinite(stamp) ? new Date(stamp).toLocaleString('zh-CN') : ''
  metric('#service', '已响应', 'good dot')
  metric(
    '#uptime',
    managerUptimeSeconds == null ? '未上报运行时间' : '服务运行 ' + duration(managerUptimeSeconds)
  )
  const down = snapshot.links.filter((link) => link.status === 'down').length
  const unknown = snapshot.links.filter((link) => link.status === 'unknown').length
  const caution = !demo && down + unknown > 0
  metric('#bridge-count', bridgeError ? '读取失败' : bridges.length || '未检出',
    bridges.length && !caution ? '' : 'wait')
  if (bridges.length) $('#bridge-count').append(node('small', ' 个可见'))
  metric(
    '#bridge-names',
    bridgeError ? '请核对 OVS 服务' : bridges.length
      ? bridges.slice(0, 2).join(' · ') + (bridges.length > 2 ? ' 等' : '')
      : '请核对网桥与权限'
  )
  renderGuest()
  const checks = currentChecks(report)
  readiness(checks, report?.ready)
  overviewHost()
  renderAddresses()
  fileState()
  const issues = []
  function showChecks(ids) {
    const targets = $$('#checks details').filter((el) =>
      el.dataset.ids.split(' ').some((id) => ids.includes(id))
    )
    for (const target of targets) target.open = true
    if (targets.length) targets[0].querySelector('summary').focus()
    else go('network')
  }
  function issue(title, detail, tone = 'wait', action) {
    const row = node('div', null, 'issue ' + tone)
    const heading = action ? button(title, action, 'issue-action') : node('strong', title)
    row.append(heading, node('p', detail))
    issues.push(row)
  }
  if (demo) issue('模拟演示', '不访问真实宿主网络，不能据此判断设备可用。', 'info')
  if (bridgeError || !bridges.length)
    issue(
      '核对 OVS 网桥',
      bridgeError?.includes('ovs-vsctl')
        ? '未找到可用的 ovs-vsctl，请核对 OVS 服务与权限。'
        : bridgeError || '请在飞牛网络设置中确认已有网桥。',
      'wait',
      () => showChecks(['ovs'])
    )
  else if (caution) {
    const detail = [down && down + ' 个不可用', unknown && unknown + ' 个待核实'].filter(Boolean).join('，')
    issue(down + unknown === bridges.length ? '网络计划未就绪' : '部分网桥需复核',
      detail + '。可在「实例与网络」继续检查，未验证来宾转发。')
  }
  if (snapshot.review)
    issue('离线操作需本机核对', '在「实例与网络」提交单次票号。只有本机管理员可以确认动作，不接入网桥。', 'info',
      () => go('network'))
  else if (isLxc() && !demo)
    snapshot.lxcControl
      ? issue('本机 LXC 控制已接入', '可在「实例与网络」创建、启停、删除与诊断容器，并导出/快照/导入备份。', 'good')
      : issue('容器控制未接入', '可管理依赖、核对网络计划。面板不能创建或启停容器，也不会接入网桥。', 'info')
  if (snapshot.lxcControl) {
    const data = snapshot.storage
    const states = ['instances', 'snapshots', 'exports', 'app'].map((k) => spaceState(data?.[k], data?.reserve))
    if (states.some((s) => s === 'low' || s === 'blocked'))
      issue('检查磁盘余量', '容器、备份或应用数据所在的磁盘空间偏低。请到「迁移」查看可用容量。', 'wait', () => go('migration'))
    else if (states.includes('unknown'))
      issue('磁盘容量待核实', '未能读取全部存储目录的容量，请刷新核实。', 'wait', () => go('migration'))
    if (!snapshot.lxcArchives?.exports || !snapshot.lxcArchives?.snapshots)
      issue('归档清单不完整', '请刷新后核对备份和快照。', 'wait', () => go('migration'))
  }
  if (instanceError) issue('实例状态不完整', instanceError)
  if (!demo && !report?.ready) {
    if (isLxc() && !report?.backend)
      issue('核实容器运行时', '检查本机 Incus 服务或原生 LXC 工具。', 'bad', () =>
        showChecks(['lxc-start', 'incus-api'])
      )
    const failed = checks.filter((c) => !c.optional && !c.ok && c.id !== 'ovs' && !c.id.startsWith('lxc-'))
    if (failed.length)
      issue('复核宿主能力', failed.map((c) => c.id).join('、') + '。', 'wait', () =>
        showChecks(failed.map((c) => c.id))
      )
  }
  if (dependencyError) issue('依赖读取失败', dependencyError)
  else if (!demo && cached == null) issue('缓存状态未上报', '未收到镜像缓存记录，请刷新核对。')
  else if (!demo && !cached)
    issue(
      isLxc() ? '准备 rootfs 或系统盘' : '准备系统镜像',
      isLxc() ? '在「依赖」中下载 iStoreOS 系统盘或准备 OpenWrt rootfs。' : '在「依赖」中准备磁盘镜像。',
      isLxc() ? 'info' : 'wait',
      () => go('dependencies')
    )
  if (!issues.length) issue('检查来宾网络', '先离线核实 DHCP、IP 和 MAC，预检不验证实际转发。', 'info')
  metric('#next-title', issues.every((el) => el.classList.contains('info') || el.classList.contains('good')) ? '操作提示' : '待处理')
  $('#issues').replaceChildren(...issues)
}

// Only the existing local snapshot is available. Do not infer portability
// from a cached installer or include host details, addresses or file paths.
function renderMoveChecklist() {
  $('#kvm-migration').hidden = isLxc()
  $('#lxc-migration').hidden = !isLxc()
  $('#archive-badge').hidden = !snapshot.lxcControl
  $('#move-recheck').hidden = !isLxc() || !snapshot.review
  if (!isLxc()) return
  const { report, demo } = info
  const { required, passed, missing, pending } = requiredChecks(currentChecks(report))
  const arch = typeof report?.arch === 'string' && /^[a-z0-9_-]{1,16}$/.test(report.arch)
    ? report.arch : '未上报'
  const summary = passed.length ? passed.length + ' / ' + required.length + ' 项通过'
    : missing.length ? '未通过' : pending ? '待核实' : '未上报'
  const ovs = snapshot.bridgeError ? '读取失败' : bridges.length ? bridges.length + ' 个可见' : '未检出'
  $('#move-scope').textContent = (demo ? '演示模式，不核实真实设备。' : '这里只核对本机。') +
    (snapshot.lxcControl
      ? '在「实例与网络」停机后导出备份或创建、恢复快照。换机后请重新核对网桥、地址和来宾数据。'
      : '飞牛面板暂不支持上传、导出或恢复 LXC 迁移包，也不能执行离线迁移。')
  facts('#move-host', [
    ['处理器架构', demo ? '模拟环境' : arch],
    ['容器后端', demo ? '未探测' : lxcBackend(report)],
    ['必查项', demo ? '未探测' : summary],
    ['OVS 网桥', demo ? '未探测' : ovs]
  ])
  const gaps = [missing.length && missing.length + ' 项未通过', pending && pending + ' 项待核实']
    .filter(Boolean).join('，')
  const limited = !required.length || pending || snapshot.bridgeError || !report?.arch
  const hint = limited ? '报告不完整，权限限制也可能影响探测结果。' : '宿主检查不能证明来宾可运行或可迁移。'
  metric('#move-result',
    demo ? '模拟结果不能代表本机或目标机的实际条件。' : (gaps ? gaps + '。' : '') + hint,
    !demo && (gaps || limited) ? 'caption wait' : 'caption')

  renderMoveCache()
}
function renderLxcArchives() {
  const host = $('#lxc-archives')
  if (!host) return
  host.hidden = !isLxc() || info.demo || !snapshot?.lxcControl
  if (host.hidden) {
    host.replaceChildren()
    return
  }
  const existing = $('#lxc-import')
  const data = snapshot.lxcArchives
  const section = (title, kind, items) => {
    const box = node('div', null, 'list')
    box.append(node('h3', title + ' · ' + archiveSummary(items), items ? '' : 'wait'))
    if (!items?.length) return box
    for (const a of [...items].sort((a, b) => b.created - a.created)) {
      const link = node('a', '下载 ' + a.name)
      link.href = 'api/v1/lxc/archives/' + kind + '/' + a.name
      link.setAttribute('download', a.name)
      const row = item(a.container, new Date(a.created).toLocaleString('zh-CN') + ' · ' + transfers.sizeLabel(a.size), [link])
      const details = node('details')
      details.append(node('summary', '查看 SHA-256'), node('code', a.sha256))
      row.append(details)
      const backup = kind === 'exports'
      const label = backup ? '备份' : '快照'
      const del = button('删除' + label, () => confirmRemoval(label, a.name, async () => {
        const body = { [backup ? 'export' : 'snapshot']: a.name, sha256: a.sha256 }
        const result = await post('lxc/' + kind + '/delete', body)
        if (result?.ok !== true) throw new Error('删除结果未确认，请刷新核实。')
        $('#modal').close()
        notice('已删除' + label + ' ' + a.name)
        await load()
      }), 'quiet danger')
      row.querySelector('.actions').append(del)
      box.append(row)
    }
    return box
  }
  const lists = node('div')
  lists.append(renderStorage())
  if (data) lists.append(section('容器备份', 'exports', data.exports), section('本机快照', 'snapshots', data.snapshots))
  else lists.append(node('p', '归档列表读取失败，请刷新核实。', 'wait'))
  if (existing) {
    host.firstElementChild.replaceWith(lists)
    setChoices(existing.querySelector('select'), bridges.map((b) => [b, b]), '沿用备份网桥')
    return
  }
  host.append(lists)
  const form = node('form', null, 'fields')
  form.id = 'lxc-import'
  const file = node('input')
  file.type = 'file'
  file.accept = '.tar.gz'
  file.required = true
  const fileLabel = node('label', '选择备份文件 (.tar.gz)')
  fileLabel.append(file)
  const name = node('input')
  name.maxLength = 60
  name.placeholder = '沿用备份名称'
  const nameLabel = node('label', '新容器名称')
  nameLabel.append(name)
  const bridge = node('select')
  setChoices(bridge, bridges.map((b) => [b, b]), '沿用备份网桥')
  const bridgeLabel = node('label', '目标 OVS 网桥')
  bridgeLabel.append(bridge)
  const mode = node('select')
  mode.add(new Option('沿用备份设置', ''))
  mode.add(new Option('静态 IPv4', 'static'))
  mode.add(new Option('上游 DHCP', 'dhcp'))
  const modeLabel = node('label', '地址模式')
  modeLabel.append(mode)
  const address = node('input')
  address.placeholder = '例如 192.168.2.253/16'
  const addressLabel = node('label', '导入后的地址（留空沿用备份内地址）')
  addressLabel.append(address)
  const gateway = node('input')
  gateway.placeholder = '例如 192.168.2.1'
  const gatewayLabel = node('label', '上游网关（可选覆盖）')
  gatewayLabel.append(gateway)
  const dns = node('input')
  dns.placeholder = '1–3 个 IPv4，以逗号分隔'
  const dnsLabel = node('label', 'DNS（可选覆盖）')
  dnsLabel.append(dns)
  const updateMode = () => {
    for (const el of [address, gateway, dns]) el.disabled = mode.value === 'dhcp'
  }
  mode.addEventListener('change', updateMode)
  const digest = node('input')
  digest.placeholder = '可选：备份的 SHA-256，用于校验上传字节'
  digest.pattern = '[a-fA-F0-9]{64}'
  const digestLabel = node('label', '备份 SHA-256（建议填写）')
  digestLabel.append(digest)
  const submit = node('button', '导入为新容器', 'primary')
  submit.type = 'submit'
  form.append(fileLabel, digestLabel, nameLabel, bridgeLabel, modeLabel, addressLabel, gatewayLabel, dnsLabel, submit)
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    if (submit.disabled || !file.files.length) return
    const options = {}
    if (name.value.trim()) options.name = name.value.trim()
    if (bridge.value) options.bridge = bridge.value
    if (mode.value) options.addressMode = mode.value
    if (mode.value !== 'dhcp') {
      if (address.value.trim()) options.address = address.value.trim()
      if (gateway.value.trim()) options.gateway = gateway.value.trim()
      if (dns.value.trim()) options.dns = dns.value.split(/[,，]/).map((v) => v.trim()).filter(Boolean)
    }
    if (digest.value.trim()) options.sha256 = digest.value.trim().toLowerCase()
    try {
      requireFreshLxc()
      if (file.files[0].size > snapshot.storage?.maxArchive) throw new Error('归档超过单文件大小上限。')
      submit.disabled = true
      // HTTP headers are byte strings. Escape non-ASCII JSON code units.
      const header = JSON.stringify(options).replace(/[^\x20-\x7e]/g, (ch) =>
        '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'))
      const result = await transfers.upload(form, file.files[0], (signal) =>
        api('lxc/import', {
          method: 'POST',
          body: file.files[0],
          signal,
          headers: { 'Content-Type': 'application/octet-stream', 'X-Fnos-Import': header }
        }))
      if (!result?.imported || !result.config?.id) throw new Error('导入结果未确认，请刷新核实，避免重复提交。')
      notice('已导入为新容器 ' + (result.config?.id || '') + '（SHA-256 ' + String(result.sha256 || '').slice(0, 16) +
        '…，默认保持停止，请核对网桥与地址后启动）。')
      form.reset()
      updateMode()
      await load()
    } catch (err) {
      notice(err.message, true)
    } finally {
      submit.disabled = false
    }
  })
  host.append(node('h3', '导入备份为新容器'),
    node('p', '归档未加密，可能含口令、密钥和订阅。只导入可信备份，建议核对完整摘要。新容器默认停止。', 'caption'), form)
}
function renderMoveCache() {
  if (!isLxc()) return
  const cached = (id) => cacheLabel(snapshot.files.get(id), true)
  facts('#move-cache', [
    ['iStoreOS 25.12.6', cached('istoreos-x86-64')],
    ['OpenWrt rootfs', cached('openwrt-rootfs-x86-64')],
    ['自备 rootfs', cached('local-rootfs-x86-64')],
    ['OpenClash .ipk', cached('openclash-ipk')],
    ['OpenClash .apk', cached('openclash-apk')]
  ])
}
function renderStatus() {
  review.render(snapshot.review)
  const label = info.demo ? '模拟演示' : info.live ? '已开放实机控制' : snapshot.lxcControl ? '本机 LXC 控制' : snapshot.review ? '需本机核对' : '实例只读'
  $('#mode').textContent = 'v1.0.1 · ' + info.runtime.toUpperCase() + ' · ' + label
  $('#mode').dataset.context = info.demo ? 'demo' : info.live || snapshot.lxcControl ? 'live' : 'preview'
  $('#create-title').textContent = isLxc() ? '创建 LXC 容器' : '创建独立实例'
  $('#artifact-title').textContent = isLxc() ? '导入本地 rootfs 或系统盘' : '导入已下载的镜像'
  $('#digest-help').textContent = isLxc()
    ? '请从可信来源核对所选文件的 SHA-256。系统盘支持 .img 和 .img.gz，rootfs 使用 .tar.gz。压缩前后的摘要不同。'
    : '格式按文件后缀预填，请先复核。请从可信来源核对文件摘要，压缩与解压后的摘要不同。'
  $('#network-link span').textContent = '查看实例'
  $('#artifact-note').hidden = !info.demo
  $('#cache-note').hidden = !isLxc() || info.demo
  $('#artifactImport [name=file]').accept = isLxc() ? '.tar.gz,.tgz,.img,.img.gz' : '.img,.img.gz'
  const importing = $('#artifactImport').hasAttribute('data-uploading')
  for (const field of $$('#artifactImport input, #artifactImport select')) field.disabled = info.demo || importing
  $('#artifactImport button').disabled = info.demo || $('#artifactImport button').hasAttribute('aria-busy')
  $('#export-title').textContent = hasArchives() ? '导出与历史归档' : '导出整机'
  $('#export-note').textContent = isLxc()
    ? '不支持导出 LXC 迁移包。'
    : active()
      ? '在「实例与网络」关机后导出。迁移包未加密，可能含订阅和凭据，请妥善保管。'
      : '只读预览不开放整机导出或历史归档。'
  const form = $('#create')
  form.querySelector('[name=imageId]').required = true
  $('#image-label').textContent = isLxc() ? 'rootfs 或系统盘镜像' : '镜像'
  $('#memory-label').textContent = isLxc() ? '内存上限 MiB' : '内存 MiB'
  $('#cpu-label').textContent = isLxc() ? 'CPU 配额（核）' : '虚拟 CPU'
  $('#runtime-note').textContent = isLxc()
    ? '填写名称、网桥和已缓存的 rootfs 或系统盘镜像创建停止状态的 LXC 容器；系统盘会自动转换为容器 rootfs，启动时由本机服务通过 veth 接入所选 OVS 网桥。'
    : '试接后 75 秒未确认将尝试撤回，仅管理本实例的虚拟网卡。'
  $('#migration-note').textContent = isLxc()
    ? 'LXC 归档与 KVM 迁移包不可混用。'
    : active()
      ? '只导入可信的 .fnrb 文件。导入到新实例，不覆盖旧磁盘，不自动启动或接入网桥。'
      : '只读预览不开放迁移包导入。'
  const format = $('#artifactImport [name=kind]')
  setChoices(
    format,
    [
      ...(isLxc() ? [['local-rootfs-x86-64', 'x86-64 rootfs .tar.gz']] : []),
      ['local-x86-64', 'x86-64 .img.gz'],
      ['local-raw-x86-64', 'x86-64 .img']
    ],
    '选择本地镜像格式'
  )
  if (isLxc() && !format.value) format.value = 'local-rootfs-x86-64'
  form.querySelector('button').textContent = isLxc() ? '创建 LXC 容器' : '创建实例'
  const blockers = [
    !isLxc() && !active() && '只读模式不创建实例',
    isLxc() && (info.demo || !snapshot.lxcControl) && '本机 LXC 管理尚未就绪，请刷新核对',
    snapshot.lxcControl && spaceState(snapshot.storage?.instances, snapshot.storage?.reserve) === 'blocked' && '容器磁盘空间不足，请先核对「迁移」页',
    snapshot.bridgeError || (!bridges.length && '没有可选的 OVS 网桥'),
    snapshot.dependencyError || (!info.demo && !snapshot.cached && (isLxc() ? '请在「依赖」中准备 rootfs 或系统盘镜像' : '请在「依赖」中准备系统镜像'))
  ].filter(Boolean)
  form.querySelector('button').disabled =
    !!blockers.length || form.querySelector('button').hasAttribute('aria-busy')
  $('#create-note').hidden = !blockers.length
  metric('#create-note', blockers.join(' · '), 'wait')
  $('#import [name=file]').disabled = isLxc() || !active() || $('#import').hasAttribute('data-uploading')
  $('#import button').disabled = isLxc() || !active() || $('#import button').hasAttribute('aria-busy')
}
// Match the earlier probe to the later OVS list by name. A missing or
// ambiguous sample must not inherit another bridge's local link state.
function visibleLinks() {
  const signals = info.report?.bridgeLinks
  if (!isLxc() || (info.demo && !Array.isArray(signals))) return []
  const samples = new Map()
  for (const link of Array.isArray(signals) ? signals : []) {
    if (link?.bridge) samples.set(link.bridge, samples.has(link.bridge) ? null : link)
  }
  // The manager already verified admin state, carrier and OVS membership, so
  // an OVS internal port reporting operstate "unknown" stays usable.
  return bridges.map((bridge) => {
    const link = samples.get(bridge)
    if (link?.status === 'up' || link?.status === 'down') return link
    return { ...link, bridge, status: 'unknown' }
  })
}
function chooseBridges() {
  network.links($('#links'), snapshot.links, info.demo, snapshot.ovs)
  setChoices(
    $('#create [name=bridge]'),
    bridges.map((v, i) => {
      const status = snapshot.links[i]?.status
      if (!status || info.demo || status === 'up') return [v, v]
      return [v, v + (status === 'down' ? ' · 链路不可用' : ' · 链路待核实')]
    }),
    '选择已有 OVS 网桥'
  )
}
// A download POST just queues the job. Keep the corresponding control locked
// across refreshes until a poll confirms success or failure.
const queued = new Set()
let checking
function updateDownloadButtons() {
  const pending = new Set(queued)
  if (checking) pending.add(checking.id)
  for (const job of jobs.values())
    if (job.kind === 'download' && job.status === 'running') pending.add(job.artifact)
  if (snapshot.stale || snapshot.outdated)
    for (const out of $$('#artifacts [data-inventory-output]')) out.replaceChildren()
  for (const control of $$('#artifacts [data-inventory]')) {
    control.disabled = !!checking || pending.has(control.dataset.inventory) || snapshot.stale === true || snapshot.outdated === true
    control.textContent = checking?.id === inventoryID ? '核对中…' : '核对离线清单'
  }
  const rubyBusy = pending.has(ruby24ID)
  for (const control of $$('#artifacts [data-ruby]')) {
    control.disabled = rubyBusy || !!checking || snapshot.stale === true || snapshot.outdated === true
    if (control.dataset.ruby === 'verify')
      control.textContent = checking?.id === ruby24ID ? '核对中…' : '核对整组'
    else control.textContent = rubyBusy ? '处理中…' : '缓存或修复整组'
  }
  for (const control of $$('#artifacts [data-download]')) {
    const busy = pending.has(control.dataset.download)
    control.disabled = busy || snapshot.stale === true || snapshot.outdated === true
    control.textContent = busy ? '处理中' : '下载'
  }
  for (const control of $$('#artifacts [data-verify]')) {
    const id = control.dataset.verify
    control.disabled = !!checking || pending.has(id) || snapshot.stale === true || snapshot.outdated === true
    control.textContent = checking?.id === id ? '校验中…' : '校验缓存'
  }
}
async function verifyArtifact(a) {
  if (a.id === 'openclash-ipk' || a.id === 'openclash-apk') clearInventory()
  if (checking || !snapshot || snapshot.outdated || snapshot.stale || snapshotAge() >= 2 * minute)
    throw new Error('请等待校验完成或刷新缓存清单。')
  const scan = { id: a.id, controller: new AbortController() }
  checking = scan
  notice('')
  updateDownloadButtons()
  const timer = setTimeout(() => scan.controller.abort(), 125000)
  try {
    const result = await api('dependencies/' + a.id + '/verify', { method: 'POST', signal: scan.controller.signal })
    if (checking !== scan) return
    if (scan.controller.signal.aborted) throw new Error('校验超时，结果未确认。')
    const file = snapshot?.files.get(a.id)
    const structure = a.kind === 'package' ? '' : a.kind
    if (file?.cached !== true || file.sha256 !== a.sha256 || file.size !== a.size ||
        result?.id !== a.id || result.size !== a.size || result.sha256 !== a.sha256 ||
        (result.structure ?? '') !== structure)
      throw new Error('校验结果与清单不符，请刷新后复核。')
    const scope = structure ? '结构检查通过。' : '未检查插件包结构。'
    notice([a.name, a.version].filter(Boolean).join(' ') + '：本次读取的大小和 SHA-256 与清单一致。' + scope + '未验证发布者签名，不代表已安装或可运行。')
    $('#notice').scrollIntoView({ block: 'nearest' })
  } catch (err) {
    if (checking === scan)
      throw scan.controller.signal.aborted ? new Error('校验超时，结果未确认。') : err
  } finally {
    clearTimeout(timer)
    if (checking === scan) {
      checking = null
      updateDownloadButtons()
    }
  }
}
async function downloadArtifact(a) {
  if (!snapshot || snapshot.outdated || snapshot.stale || snapshotAge() >= 2 * minute)
    throw new Error('缓存状态待核实，请刷新后再下载。')
  if (a.id === 'openclash-ipk' || a.id === 'openclash-apk') clearInventory()
  const current = session
  queued.add(a.id)
  updateDownloadButtons()
  try {
    const job = await post('dependencies/' + a.id + '/download')
    track(job, a.name, a.id)
  } finally {
    if (current === session) {
      queued.delete(a.id)
      updateDownloadButtons()
    }
  }
}
function artifactRow(a, expanded) {
  const actions = []
  if (a.url && a.cached === false && !info.demo) {
    const ctl = button('下载', () => downloadArtifact(a))
    ctl.dataset.download = a.id
    ctl.setAttribute('aria-label', '下载 ' + a.name + ' ' + a.version)
    actions.push(ctl)
  }
  if (a.url && a.cached === true && !info.demo && typeof a.id === 'string' &&
      /^[a-z0-9][a-z0-9-]{0,40}$/.test(a.id) && typeof a.sha256 === 'string' &&
      /^[a-f0-9]{64}$/.test(a.sha256) && Number.isSafeInteger(a.size) && a.size > 0) {
    const ctl = button('校验缓存', () => verifyArtifact(a))
    ctl.dataset.verify = a.id
    ctl.title = '只重读本地缓存，不下载、不安装。'
    ctl.setAttribute('aria-label', '校验缓存 ' + a.name + ' ' + a.version)
    actions.push(ctl)
  }
  // These are catalog pins or previously recorded metadata, not a new
  // verification. Never follow a URL or fetch a digest from the browser.
  const size = transfers.sizeLabel(a.size)
  const row = item(a.name, null, actions)
  const caption = row.querySelector('.caption')
  for (const value of [a.version, a.format, a.arch, size].filter(Boolean))
    caption.append(node('span', value))
  if (info.demo || (!a.url && a.cached === false)) {
    caption.append(node('span', a.url ? '不下载' : '本地导入'))
  } else {
    const state = node('span', cacheLabel(a), a.cached === true ? 'info' : '')
    state.dataset.cacheState = ''
    caption.append(state)
  }
  if (!a.url && !a.sha256) return row
  const detail = node('details')
  detail.dataset.artifact = a.id
  detail.open = expanded.has(a.id)
  const summary = node('summary', a.url ? '来源与摘要' : '文件摘要')
  summary.setAttribute('aria-label', summary.textContent + ' · ' + a.name + ' ' + a.version)
  const meta = node('dl')
  if (a.url) meta.append(node('dt', '下载地址'), node('dd', a.url))
  if (a.sha256) meta.append(node('dt', a.url ? '预期 SHA-256' : '入库时的 SHA-256'), node('dd', a.sha256))
  detail.append(summary, meta)
  if (a.kind === 'package')
    detail.append(node('p', '按来宾系统的包管理器选择 ipk（opkg）或 apk，不在飞牛宿主机安装。', 'caption'))
  if (a.id === 'openwrt-rootfs-x86-64')
    detail.append(node('p', '这是 OpenWrt 根文件系统，不含 iStoreOS。', 'caption'))
  row.append(detail)
  return row
}
const ruby24ID = 'openwrt-24-ruby'
const ruby24Path = 'dependency-sets/openwrt-24-ruby/'
function ruby24Notice(report, members) {
  if (report?.scope !== 'openwrt-24.10.8-ruby-cache-only' ||
      report.indexSHA256 !== 'ed5bd9e01b991092231b411ea8fabb93bdb8ba557890a087bf8296398d97da65' ||
      !Array.isArray(report.files) || report.files.length !== 11 || members.length !== 11)
    throw new Error('整组结果与清单不符，请刷新后复核。')
  const missing = [], bad = []
  for (const [i, a] of members.entries()) {
    const f = report.files[i]
    const current = snapshot?.files.get(a.id)
    if (!f || f.id !== a.id || f.size !== a.size || f.sha256 !== a.sha256 ||
        current?.sha256 !== a.sha256 || current?.size !== a.size ||
        !['matched', 'missing', 'mismatch', 'unreadable'].includes(f.state))
      throw new Error('整组结果与清单不符，请刷新后复核。')
    if (f.state === 'missing') missing.push(a.name)
    else if (f.state !== 'matched') bad.push(a.name)
  }
  const message = ['Ruby 依赖：本次逐项核对，' + (11 - missing.length - bad.length) + '/11 个文件与固定摘要相符。']
  if (missing.length) message.push('缺少：' + missing.join('、') + '。')
  if (bad.length) message.push('不符或不可读：' + bad.join('、') + '。')
  message.push('未检查来宾兼容性，不代表已安装。')
  notice(message.join(''), bad.length > 0)
  $('#notice').scrollIntoView({ block: 'nearest' })
}
async function ruby24Action(mode, members) {
  if (!snapshot || snapshot.stale || snapshot.outdated || snapshotAge() >= 2 * minute ||
      checking || queued.has(ruby24ID) || info.demo || !isLxc() ||
      [...jobs.values()].some((j) => j.artifact === ruby24ID && j.status === 'running'))
    throw new Error('请等待操作完成或刷新清单。')
  const current = session
  const scan = { id: ruby24ID, controller: new AbortController() }
  if (mode === 'verify') checking = scan
  else queued.add(ruby24ID)
  notice('')
  updateDownloadButtons()
  const timer = setTimeout(() => scan.controller.abort(), 125000)
  try {
    const result = await api(ruby24Path + mode, { method: 'POST', signal: scan.controller.signal })
    if (current !== session) return
    if (scan.controller.signal.aborted) throw new Error()
    if (mode === 'verify') ruby24Notice(result, members)
    else if (result?.kind === 'download' && result.status === 'running' && /^[0-9a-f]{24}$/.test(result.id))
      track(result, 'Ruby 依赖缓存 · 24.10.8', ruby24ID)
    else throw new Error('未确认缓存任务，先刷新核实，不要直接重复提交。')
  } catch (err) {
    if (current === session)
      throw scan.controller.signal.aborted ? new Error('请求超时，先核实缓存和任务状态。') : err
  } finally {
    clearTimeout(timer)
    if (current === session) {
      if (checking === scan) checking = null
      queued.delete(ruby24ID)
      updateDownloadButtons()
    }
  }
}
function ruby24Row(members, expanded) {
  const valid = members.length === 11 && new Set(members.map((a) => a.id)).size === 11 &&
    members.every((a) => /^owrt24-[a-z0-9-]+$/.test(a.id) && a.kind === 'package' && a.arch === 'x86_64' &&
      a.format === 'ipk' && typeof a.cached === 'boolean' && /^[0-9a-f]{64}$/.test(a.sha256) &&
      Number.isSafeInteger(a.size) && a.size > 0)
  if (!valid) return item('Ruby 依赖清单不完整', '请刷新后再核对，不会自动下载。')
  const detail = node('details')
  detail.dataset.artifact = ruby24ID
  detail.open = expanded.has(ruby24ID)
  detail.append(node('summary', 'OpenWrt 24.10.8 · Ruby 依赖（11 个 IPK）'))
  detail.append(node('p', '仅适用于 24 版 x86_64 候选依赖，不适用于 25 版 APK。整组共 ' +
    transfers.sizeLabel(members.reduce((n, a) => n + a.size, 0)) +
    '。缓存时会补齐缺项、重新下载并替换损坏文件；核对只读本地。不会安装软件或修改来宾。', 'caption'))
  if (!info.demo) {
    const verify = button('核对整组', () => ruby24Action('verify', members))
    const fetch = button('缓存或修复整组', () => ruby24Action('download', members))
    verify.dataset.ruby = 'verify'
    fetch.dataset.ruby = 'download'
    const group = node('div', null, 'actions')
    group.append(verify, fetch)
    detail.append(group)
  }
  for (const a of members) {
    const entry = node('details')
    entry.dataset.artifact = a.id
    entry.open = expanded.has(a.id)
    const summary = node('summary', a.name + ' · ' + a.version + ' · ')
    const state = node('span', info.demo ? '不下载' : cacheLabel(a))
    if (!info.demo) state.dataset.cacheState = ''
    summary.append(state)
    const meta = node('dl')
    meta.append(node('dt', '固定来源'), node('dd', a.url), node('dt', '预期 SHA-256'), node('dd', a.sha256))
    entry.append(summary, meta)
    detail.append(entry)
  }
  return detail
}
// Inventory is a one-shot observation of two *cache files*, never guest state.
// A replacement list, import, lock or expiry must invalidate even a late reply.
const inventoryID = 'openclash-inventory'
const localRootID = 'local-rootfs-x86-64'
function clearInventory() {
  if (checking?.id === inventoryID) {
    checking.invalid = true
    checking.controller.abort()
  }
  for (const out of $$('#artifacts [data-inventory-output]')) out.replaceChildren()
}
function inventoryPair(root, plugin) {
  const cached = (a) => a?.cached === true && Number.isSafeInteger(a.size) && a.size > 0 &&
    typeof a.sha256 === 'string' && /^[a-f0-9]{64}$/.test(a.sha256)
  return cached(root) && root.id === localRootID && root.kind === 'rootfs' &&
    root.arch === 'x86_64' && root.format === 'tar.gz' && cached(plugin) &&
    root.inventoryPlugin === plugin.id && plugin.kind === 'package' &&
    plugin.id === 'openclash-' + plugin.format && plugin.version === '0.48.002' &&
    ((plugin.format === 'ipk' && plugin.arch === 'all') || (plugin.format === 'apk' && plugin.arch === 'noarch'))
}
const inventoryKmods = ['kmod-tun', 'kmod-nft-tproxy', 'kmod-inet-diag']
// Compare two independent observations. Never infer guest access from host evidence
// or host capability from guest package names. No extra status request or probe.
function kernelComparison(records) {
  const checks = info.report?.checks
  const current = info.demo === false && info.live === false && info.runtime === 'lxc' &&
    info.report?.arch === 'amd64' && Number.isFinite(snapshot?.sampled?.server) &&
    Date.parse(info.observedAt) === snapshot.sampled.server && !snapshot.stale && !snapshot.outdated &&
    snapshotAge() < 2 * minute && Array.isArray(checks) && checks.length <= 64 &&
    !checks.some((c) => c?.id === 'probe')
  function host(id, optional = false) {
    const matches = current ? checks.filter((c) => c?.id === id) : []
    const c = matches[0]
    if (matches.length !== 1 || (c.optional === undefined ? false : c.optional) !== optional ||
        !['available', 'missing', 'unknown'].includes(c.status) || c.ok !== (c.status === 'available'))
      return '待核实'
    if (c.status === 'unknown') return '待核实'
    if (id === 'tun') return c.ok ? '节点可见，未打开' : '未发现有效节点'
    return c.ok ? '有启用证据' : '配置明确禁用'
  }
  const guest = (name) => name + '：根盘' + (records.includes(name) ? '有记录' : '缺记录') + ' · 宿主 '
  return [
    'LXC 共享宿主内核。对照的是上次宿主预检和本次离线清单，不证明容器能使用这些功能。',
    guest('kmod-tun') + 'TUN ' + host('tun'),
    guest('kmod-nft-tproxy') + 'nft_tproxy ' + host('nft_tproxy'),
    guest('kmod-inet-diag') + ['inet', 'tcp', 'udp', 'raw']
      .map((kind) => kind.toUpperCase() + ' ' + host(kind + '_diag', true)).join('、')
  ]
}
function inventoryText(r, root, plugin) {
  const apk = plugin.format === 'apk'
  const m = r?.verifiedArtifact
  const names = (v) => Array.isArray(v) && v.length <= 32 &&
    v.every((name) => typeof name === 'string' && /^[a-z0-9][a-z0-9.+_-]{0,63}$/.test(name)) &&
    new Set(v).size === v.length
  const key = r?.guestAPKCheck
  const mismatch = new Error('清单和核对结果不一致，请刷新后重新核对。')
  if (!inventoryPair(root, plugin) || r?.scope !== 'offline-inventory-only' ||
      r.rootfsSHA256 !== root.sha256 || r.guestArch !== root.arch ||
      r.guestRelease !== (apk ? 'iStoreOS 25.12.6-2026112721' : 'iStoreOS 24.10.8-2026073111') ||
      r.packageManager !== (apk ? 'apk' : 'opkg') || !Number.isSafeInteger(r.packageRecords) ||
      r.packageRecords < 1 || r.packageRecords > 16384 || m?.name !== 'luci-app-openclash' ||
      m.version !== plugin.version || m.arch !== plugin.arch || m.format !== plugin.format ||
      m.sha256 !== plugin.sha256 || !names(m.depends) || m.depends.length !== (apk ? 11 : 10) ||
      !names(r.missingDeclared) || !names(r.missingFirewall4) || !names(r.kernelPackageRecords) ||
      !r.kernelPackageRecords.every((name) => inventoryKmods.includes(name)) ||
      !inventoryKmods.every((name) => r.kernelPackageRecords.includes(name) !== r.missingFirewall4.includes(name)) ||
      !m.depends.includes('kmod-tun') || r.missingDeclared.includes('kmod-tun') !== r.missingFirewall4.includes('kmod-tun') ||
      !r.missingDeclared.every((name) => m.depends.includes(name)) ||
      typeof r.openClashRecord !== 'boolean' || typeof r.mihomoRecord !== 'boolean' ||
      !Array.isArray(r.notChecked) ||
      !['publisher-signature', 'service-state', 'mihomo-core', 'host-kernel-capabilities', 'network']
        .every((x) => r.notChecked.includes(x)))
    throw mismatch
  const lines = [
    r.guestRelease + ' · ' + r.packageManager + ' · 本次读取 ' + r.packageRecords + ' 条软件包记录',
    '插件声明缺项：' + (r.missingDeclared.join('、') || '未见') +
      '。Firewall4 清单缺项：' + (r.missingFirewall4.join('、') || '未见') + '。'
  ]
  if (apk) {
    if (key?.keyCount !== 3 || key.signerKeyID !== '6106a7dc78ca3a7f9de126f4b12ecc77' ||
        key.status !== 'no-matching-guest-key') throw mismatch
    lines.push('该 APK 与根盘里的 3 把公钥均不匹配。不能据此安装，也不能改用 24 版 IPK。')
  } else if (key !== undefined) throw mismatch
  else if (r.missingDeclared.includes('ruby') || r.missingDeclared.includes('ruby-yaml'))
    lines.push('下方 24 版 Ruby 依赖组可单独核对缓存。缓存文件不会补齐根盘内的缺项。')
  lines.push('数据库中 OpenClash：' + (r.openClashRecord ? '有记录' : '未见记录') +
    '；Mihomo：' + (r.mihomoRecord ? '有记录' : '未见记录') + '。仅限本次离线文件，未验证发布者、核心文件或运行状态。')
  return lines.concat(kernelComparison(r.kernelPackageRecords))
}
async function inspectInventory(root, plugin, output) {
  if (!snapshot || snapshot.stale || snapshot.outdated || snapshotAge() >= 2 * minute ||
      checking || !key || info.demo || !isLxc() || transfers.uploading || !inventoryPair(root, plugin) ||
      snapshot.files.get(root.id) !== root || snapshot.files.get(plugin.id) !== plugin ||
      queued.has(plugin.id) || [...jobs.values()].some((j) => j.artifact === plugin.id && j.status === 'running'))
    throw new Error('请等待当前操作结束，并刷新清单后再核对。')
  const current = session, original = snapshot
  const scan = { id: inventoryID, controller: new AbortController() }
  checking = scan
  output.replaceChildren()
  notice('')
  updateDownloadButtons()
  const timer = setTimeout(() => scan.controller.abort(), 125000)
  try {
    const data = await api('dependency-sets/openclash/inventory', { method: 'POST', signal: scan.controller.signal })
    if (checking !== scan || scan.invalid || session !== current || snapshot !== original) return
    if (scan.controller.signal.aborted || snapshot.stale || snapshot.outdated || snapshotAge() >= 2 * minute ||
        snapshot.files.get(root.id) !== root || snapshot.files.get(plugin.id) !== plugin)
      throw new Error('缓存状态已变化，请刷新后重新核对。')
    output.replaceChildren(...inventoryText(data, root, plugin).map((line) => node('div', line)))
  } catch (e) {
    if (current === session && checking === scan && !scan.invalid && original === snapshot)
      throw scan.controller.signal.aborted ? new Error('核对已中止或超时，未保留旧结果。') : e
  } finally {
    clearTimeout(timer)
    if (checking === scan) {
      checking = null
      updateDownloadButtons()
    }
  }
}
function inventoryRow() {
  const root = snapshot.files.get(localRootID)
  const title = 'OpenClash · 离线依赖'
  if (!root?.cached)
    return item(title, '需要受支持的 iStoreOS 派生根盘和对应插件。普通 OpenWrt 与整盘镜像不适用。')
  if (!['openclash-ipk', 'openclash-apk'].includes(root.inventoryPlugin))
    return item(title, '此根盘不在已核对的 iStoreOS 派生版本内，不能据此判断依赖。')
  const plugin = snapshot.files.get(root.inventoryPlugin)
  const label = root.inventoryPlugin === 'openclash-ipk' ? '24 版 · IPK' : '25 版 · APK'
  if (!inventoryPair(root, plugin))
    return item(title, label + '：请先核对并缓存下方对应的 OpenClash 插件。')
  const output = node('div', null, 'caption')
  output.dataset.inventoryOutput = ''
  output.setAttribute('role', 'status')
  const control = button('核对离线清单', () => inspectInventory(root, plugin, output))
  control.dataset.inventory = plugin.id
  const row = item(title, label + '。只读本地根盘和插件，查缺包与格式，不下载、不安装。', [control])
  row.querySelector('.caption').append(output)
  return row
}
function isInstanceImage(a) {
  return a.kind === 'image' || (isLxc() && a.kind === 'rootfs')
}
function renderArtifacts(all) {
  const pick = all.filter((a) => a.cached === true && isInstanceImage(a))
  if (info.demo)
    pick.push({ id: isLxc() ? 'openwrt-rootfs-x86-64' : 'demo-image', name: '演示镜像（无实际下载）' })
  setChoices(
    $('#create [name=imageId]'),
    pick.map((a) => [a.id, a.name + (isLxc() && a.kind === 'image' ? '（整盘镜像，自动转换为容器 rootfs）' : '')]),
    isLxc() ? '先下载或导入 rootfs / 系统盘镜像' : '先下载或导入镜像'
  )
  const imageSelect = $('#create [name=imageId]')
  if (isLxc() && !imageSelect.value && pick.length) imageSelect.value = pick[0].id
  if (snapshot.dependencyError) {
    $('#artifacts').replaceChildren(node('p', snapshot.dependencyError))
    return
  }
  const expanded = new Set($$('#artifacts details[open]').map((el) => el.dataset.artifact))
  const isRuby = (a) => typeof a.id === 'string' && a.id.startsWith('owrt24-')
  const ruby = all.filter(isRuby)
  $('#artifacts').replaceChildren(
    ...(isLxc() && !info.demo ? [inventoryRow()] : []),
    ...all.filter((a) => !isRuby(a) && (isLxc() ? a.kind === 'rootfs' || a.kind === 'image' || a.kind === 'package' : a.kind !== 'rootfs')).map((a) => artifactRow(a, expanded)),

  )
  updateDownloadButtons()
}
// One opt-in, read-only refresh loop per unlocked session. Its next poll is
// scheduled only after the last read settled, never by a fixed interval.
const automatic = $('#auto-refresh')
const minute = 60000
let dashboardTimer
function snapshotAge() {
  const { clock, wall } = snapshot.sampled
  return Math.max(0, performance.now() - clock, Date.now() - wall)
}
function canRefreshDashboard() {
  return key && automatic.checked && !document.hidden &&
    !$('dialog[open], button[aria-busy], #checks :focus-visible, #issues :focus-visible') &&
    !transfers.busy && !checking && !queued.size && !polling && ![...jobs.values()].some((j) => j.status === 'running') &&
    !entries.some((row) => row.config.trialUntil)
}
// Expiry only gates mutating actions and shows a banner. The last verified
// values stay visible so the page never fills with "待刷新" placeholders; the
// privileged-backend line is the one claim that must not look fresh.
function markOutdated() {
  snapshot.outdated = true
  if (snapshot.lxcControl) renderGuest()
  $('#freshness').hidden = false
  review.render(snapshot.review)
  if (isLxc() && !info.demo && info.localBackend?.scope === 'local-preflight-only') overviewHost(true)
}
const refreshInterval = 30000
let retryAfter = 0
function scheduleDashboard() {
  clearTimeout(dashboardTimer)
  if (!key || !snapshot || document.hidden) return
  const age = snapshotAge()
  if (age >= 2 * minute && !snapshot.stale) {
    $('#freshness').textContent = '数据已超过 2 分钟，请刷新后再操作。'
    markOutdated()
  }
  if ($('#refresh').disabled) {
    dashboardTimer = setTimeout(scheduleDashboard, 5000)
    return
  }
  if (automatic.checked && canRefreshDashboard()) {
    if (retryAfter && performance.now() < retryAfter) {
      dashboardTimer = setTimeout(scheduleDashboard, Math.ceil(retryAfter - performance.now()))
      return
    }
    if (age >= refreshInterval || snapshot.stale || snapshot.outdated) {
      void load(true)
      return
    }
    dashboardTimer = setTimeout(scheduleDashboard, Math.max(1000, refreshInterval - age))
  } else {
    dashboardTimer = setTimeout(scheduleDashboard, 5000)
  }
}
automatic.addEventListener('change', scheduleDashboard)
document.addEventListener('visibilitychange', () => {
  if (document.hidden) clearInventory()
  if (!document.hidden && key && snapshot && isLxc()) renderGuest()
  scheduleDashboard()
})
async function load(background = false) {
  clearInventory()
  clearTimeout(dashboardTimer)
  const ticket = ++generation
  const obsolete = () => ticket !== generation || (background && !canRefreshDashboard())
  const refresh = $('#refresh')
  const keyboardFocus = refresh.matches(':focus-visible')
  refresh.disabled = true
  scheduleDashboard()
  $('#workspace').setAttribute('aria-busy', 'true')
  if (!background) metric('#observed', '正在刷新…')
  try {
    const status = await query('status')
    if (obsolete()) return
    const sampled = { clock: performance.now(), wall: Date.now(), server: Date.parse(status.observedAt) }
    if (
      !['lxc', 'kvm'].includes(status.runtime) ||
      typeof status.demo !== 'boolean' ||
      typeof status.live !== 'boolean' ||
      (status.live && (status.demo || status.runtime !== 'kvm')) ||
      (status.report?.checks != null && !Array.isArray(status.report.checks))
    )
      throw new Error('管理器状态不完整，请刷新重试')
    const [b, a, i, e, o] = await Promise.allSettled([
      query('bridges'), query('dependencies'), query('instances'),
      hasArchives(status) ? query('exports') : undefined,
      status.runtime === 'lxc' && !status.demo ? query('ovs/bridges') : undefined
    ])
    if (obsolete()) return
    if ((b.status === 'fulfilled' && b.value != null && !Array.isArray(b.value)) ||
        (a.status === 'fulfilled' && !Array.isArray(a.value)) ||
        (i.status === 'fulfilled' && (
          !Array.isArray(i.value?.instances) ||
          (i.value.runtime != null && i.value.runtime !== status.runtime) ||
          (status.runtime === 'lxc' && !['local', 'unavailable'].includes(i.value.instanceControl))
        )))
      throw new Error('管理器列表数据不完整，请刷新核实。')
    const bridgeError = b.status === 'rejected' ? b.reason.message
      : b.value == null ? '未收到 OVS 网桥列表，请刷新核实。' : ''
    // A transient failure should not erase previously available data. On a
    // manual refresh, unavailable probes are reported individually as usual.
    if (background && (
      (!snapshot.bridgeError && bridgeError) ||
      (!snapshot.dependencyError && a.status === 'rejected') ||
      (!snapshot.instanceError && (i.status === 'rejected' || i.value.warning))
    )) throw new Error('部分数据未能重新读取。')
    let lxcArchives
    const local = status.runtime === 'lxc' && !status.demo && i.value?.instanceControl === 'local'
    if (local) {
      const lists = await Promise.allSettled(['exports', 'snapshots'].map((kind) => query('lxc/archives?kind=' + kind)))
      if (obsolete()) return
      const items = (v) => v.status === 'fulfilled' && Array.isArray(v.value) ? v.value : null
      lxcArchives = { exports: items(lists[0]), snapshots: items(lists[1]) }
    }
    if (info.runtime !== status.runtime || info.demo !== status.demo) lastPlan = undefined
    info = status
    bridges = b.status === 'fulfilled' ? b.value || [] : []
    const artifacts = a.status === 'fulfilled' ? a.value || [] : []
    const images = artifacts.filter(isInstanceImage)
    snapshot = {
      sampled,
      links: visibleLinks(),
      files: new Map(artifacts.map((file) => [file.id, file])),
      bridgeError,
      dependencyError: a.status === 'rejected' ? a.reason.message : '',
      instanceError: i.status === 'rejected' ? i.reason.message : i.value.warning || '',
      lxcControl: isLxc() && i.value?.instanceControl === 'local',
      review: isLxc() && !info.demo && !info.live && i.value?.runtime === 'lxc' &&
        i.value.instanceControl === 'unavailable' && !i.value.warning && i.value.reviewProtocol === 'local-once/v1',
      guest: isLxc() && i.value?.runtime === 'lxc' && ['unavailable', 'local'].includes(i.value.instanceControl)
        ? i.value.guest : undefined,
      archives: transfers.readIndex(e.value),
      storage: local ? i.value.storage : undefined,
      lxcArchives,
      ovs: o.status === 'fulfilled' && Array.isArray(o.value) ? o.value : undefined,
      cached: images.length && images.every((v) => typeof v.cached === 'boolean')
        ? images.filter((v) => v.cached).length : null
    }
    chooseBridges()
    renderStatus()
    renderArtifacts(artifacts)
    renderMoveChecklist()
    renderInstances(i.status === 'fulfilled' ? i.value.instances || [] : [])
    renderLxcArchives()
    renderTrials()
    overview()
    renderExports()
    retryAfter = 0
    automatic.disabled = false
    $('#freshness').hidden = true
  } catch (err) {
    if (obsolete()) return
    if (snapshot) {
      retryAfter = performance.now() + refreshInterval
      snapshot.stale = true
      const stamp = Date.parse(info.observedAt)
      const prior = Number.isFinite(stamp) ? timeFormat.format(stamp) + ' 采集的' : '上次的'
      $('#freshness').hidden = false
      $('#freshness').textContent = '刷新失败，以下仍是' + prior + '数据。请稍后刷新核实。'
      markOutdated()
      renderTrials()
      metric('#observed', '刷新失败', 'wait')
    }
    if (!background) throw err
  } finally {
    if (ticket === generation) {
      refresh.disabled = false
      $('#workspace').removeAttribute('aria-busy')
      // Disabling a button moves keyboard focus to the document. Do not
      // steal it back if the operator moved to another control meanwhile.
      if (keyboardFocus && document.activeElement === document.body) refresh.focus({ preventScroll: true })
      scheduleDashboard()
    }
  }
}
function modal(title, content) {
  $('#modalTitle').textContent = title
  $('#modalNotice').hidden = true
  $('#modalBody').replaceChildren(...content)
  if (!$('#modal').open) $('#modal').showModal()
  $('#modal').scrollTop = $('#modalBody').scrollTop = 0
}
function showLastPlan() {
  if (lastPlan) modal('LXC 网络计划（不执行）', network.preview(lastPlan))
}
function confirmRemoval(kind, target, remove) {
  requireFreshLxc()
  const cancel = button('取消', () => $('#modal').close())
  cancel.autofocus = true
  const confirm = button('确认删除' + kind, remove, 'quiet danger')
  const actions = node('div', null, 'actions')
  actions.append(cancel, confirm)
  modal('删除' + kind, [
    node('strong', target),
    node('p', kind === '容器' ? '将永久删除该容器的配置和根文件系统。请先导出并核实备份。' :
      kind === '备份' ? '此操作会永久删除本机导出文件。请确认已另存并校验所需备份。' :
        '此快照将永久删除，无法再用它恢复容器。', 'wait'),
    actions
  ])
}
function instanceCard(row) {
  const c = row.config
  const root = node('article', null, 'address-row instance-card')
  const title = node('div', null, 'row')
  const running = row.state === 'running', stopped = row.state === 'stopped'
  const tone = running ? 'good' : stopped ? 'muted' : 'wait'
  title.append(node('h3', c.name || c.id), node('span', stateLabel[row.state] || '未确认', 'badge ' + tone))
  const ipv4 = (row.addresses || []).filter((a) => !a.includes(':'))
  const data = node('dl')
  for (const [label, value] of [
    ['实际 IPv4', ipv4.join('、') || (running ? '未获取' : '—')],
    ['配置 IPv4', c.addressMode === 'dhcp' ? '上游 DHCP' : c.address],
    ['MAC', c.mac],
    ['目标网桥', c.bridge],
    ['OVS 端口 / 链路', row.ovsPort > 0 ? row.ovsPort + ' / ' + (row.ovsLink || '未知') : '未接入'],
    ['宿主 veth', row.veth],
    [row.limitsConfigured ? '内存上限 / CPU 配额' : '计划内存 / CPU（限制未核实）', c.memoryMiB + ' MiB / ' + c.vcpus + ' 核'],
    ['上游网关', c.gateway],
    ['DNS', c.dns?.join('、')]
  ]) {
    const cell = node('div')
    cell.append(node('dt', label), node('dd', value || '—'))
    data.append(cell)
  }
  root.append(title, node('p', [c.id, c.imageId, row.pid && 'PID ' + row.pid].filter(Boolean).join(' · '), 'caption'), data)
  if (snapshot.instanceError || !snapshot.lxcControl) {
    root.append(node('p', snapshot.instanceError || '本机控制不可用', 'wait'))
    return root
  }
  const actions = node('div', null, 'actions')
  if (running) {
    actions.append(button('停止', () => act(c, 'stop')), button('安装 OpenClash', () => installOpenClash(c)))
  } else if (stopped) {
    actions.append(button('启动', () => act(c, 'start'), 'primary'),
      button('导出备份', () => exportContainer(c)), button('创建快照', () => snapshotContainer(c)),
      button('恢复快照', () => restoreSnapshot(c)))
  }
  actions.append(button('网络诊断', () => diagnose(c)))
  if (stopped) actions.append(button('删除容器', () =>
    confirmRemoval('容器', c.name + ' · ' + c.id, () => act(c, 'remove')), 'quiet danger'))
  root.append(actions)
  return root
}
function renderInstances(rows) {
  entries = rows
  const el = $('#instances')
  if (isLxc()) {
    const empty = snapshot.lxcControl ? '尚未创建容器。请先准备 rootfs 或系统盘镜像，再填写下方配置。' : '未接入本机容器控制。'
    if (rows.length) el.replaceChildren(...rows.map(instanceCard))
    else el.replaceChildren(node('p', snapshot.instanceError || empty, 'muted'))
    return
  }
  if (!rows.length) {
    el.replaceChildren(
      node('p', snapshot.instanceError || (snapshot.review ? '未直接管理容器。原生 LXC 的本机核对与网络计划、Incus 快照相互独立。' : '尚无实例。'), 'muted')
    )
    return
  }
  el.replaceChildren(
    ...rows.map(({ config: c, state, connected }) => {
      const actions = []
      const title = instanceName(c)
      const bridge = c.hold ? '源网桥 ' + (c.bridge || '未记录') : c.bridge
      if (!active() || snapshot.instanceError)
        return item(title, [
          snapshot.instanceError || '只读配置', holdNote(c), bridge, c.address || '上游 DHCP', '实际 IP 未采集'
        ].filter(Boolean).join(' · '))
      if (c.hold === 'network' && state === 'stopped' && bridges.length)
        actions.push(button('映射网桥', () => networkReview(c)))
      else if (!c.hold && state === 'stopped') actions.push(button('断网启动', () => act(c, 'start')))
      else if (!c.hold && state === 'running') {
        actions.push(
          button('关机', () => act(c, 'stop')),
          button('控制台说明', () => consolePlan(c))
        )
        if (connected && validTrialId(c) && trialSeconds(c) > 0) {
          const confirm = button('确认保留', () => act(c, 'confirm'), 'primary')
          confirm.dataset.confirm = c.id
          actions.push(confirm)
        }
        if (connected) actions.push(button('断开网卡', () => act(c, 'disconnect')))
        else if (!c.trialUntil) actions.push(button('试接 OVS', () => connect(c)))
      }
      if (state === 'stopped' && !c.hold)
        actions.push(button('整机导出', async () => track(await post('instances/' + c.id + '/export'), title)))
      const row = item(title, [
        stateLabel[state] || state, bridge, c.address || '上游 DHCP', c.mac,
        state === 'unknown' ? '网卡未确认' : connected ? '已接入' : '断网'
      ].filter(Boolean).join(' · '), actions)
      if (c.hold) {
        const note = c.hold === 'network' && !bridges.length ? '，请先检查目标 OVS 网桥。' : ''
        row.firstChild.append(node('p', holdNote(c) + note, 'wait'))
      }
      return row
    })
  )
}

// Show a countdown against the manager's clock, not the user's local time.
// Only the server can withdraw the NIC. Expiry here triggers a read, not a POST.
let trialTimer
function validTrialId(config) {
  return typeof config.trialId === 'string' && /^[a-f0-9]{24}$/.test(config.trialId)
}
function trialSeconds(config) {
  const remaining = Date.parse(config.trialUntil) - snapshot.sampled.server - snapshotAge()
  return Number.isFinite(remaining) ? Math.max(0, Math.ceil(remaining / 1000)) : null
}
function renderTrials() {
  clearTimeout(trialTimer)
  const list = $('#trial-list')
  const rows = !isLxc() && active() ? entries.filter((e) => e.config.trialUntil) : []
  $('#trial-banner').hidden = !rows.length
  list.replaceChildren()
  if (!rows.length) return
  const buttons = new Map($$('#instances [data-confirm]').map((el) => [el.dataset.confirm, el]))
  const slots = rows.map(({ config, connected }) => {
    const line = node('div')
    const text = node('span')
    line.append(node('strong', instanceName(config) + '：'), text)
    list.append(line)
    return { config, connected, text, confirm: buttons.get(config.id) }
  })
  const counting = new Set()
  function update() {
    let expired = false
    for (const { config, connected, text, confirm } of slots) {
      const seconds = trialSeconds(config)
      if (snapshot.stale || snapshot.instanceError || seconds == null) {
        text.textContent = '状态未核实，请刷新。'
        if (confirm) confirm.disabled = true
      } else if (seconds > 0) {
        counting.add(config.id)
        text.textContent = (connected ? '' : '网卡未接入，仍有试接记录。') +
          '剩余约 ' + seconds + ' 秒，未确认将尝试断开网卡。' +
          (validTrialId(config) ? '' : '旧试接不可确认，请先断开或等待撤回。')
      } else {
        if (counting.delete(config.id)) expired = true
        if (confirm) confirm.disabled = true
        text.textContent = '试接已到期，撤回结果待核实。'
      }
    }
    if (expired) {
      trialTimer = setTimeout(() => {
        if (key && !snapshot.stale && !$('#refresh').disabled)
          load().catch((e) => notice(e.message, true))
      }, 250)
    } else if (counting.size) trialTimer = setTimeout(update, 1000)
  }
  update()
}
async function act(c, action, value) {
  if (!snapshot || snapshot.stale) throw new Error('状态已过期，请关闭弹窗并刷新。')
  if (action === 'connect' || action === 'review') {
    const current = entries.find((e) => e.config.id === c.id)?.config
    const target = action === 'review' ? value?.bridge : c.bridge
    if (snapshotAge() >= 2 * minute || snapshot.bridgeError || snapshot.instanceError ||
        !current || current.bridge !== c.bridge || current.mac !== c.mac || !bridges.includes(target))
      throw new Error('网桥或实例状态待核实，请关闭弹窗并刷新后再操作。')
  }
  if (action === 'confirm') {
    const current = entries.find((e) => e.config.id === c.id)
    if (!validTrialId(c) || !(trialSeconds(c) > 0) || snapshot.instanceError ||
        !current?.connected || current.config.trialId !== c.trialId)
      throw new Error('这次试接已到期或状态已变化，请刷新后核对。')
    value = { trialId: c.trialId }
  }
  const result = await post('instances/' + c.id + '/' + action, value)
  if (result?.ok !== true) throw new Error('操作结果未确认，请刷新核对，不要直接重复操作。')
  $('#modal').close()
  notice('')
  await load()
  if (key && action === 'review') {
    const copy = entries.find((e) => e.config.id === c.id)
    if (!copy || copy.config.hold || copy.config.bridge !== value.bridge || snapshot.instanceError)
      throw new Error('映射结果待核实，请刷新检查新实例。')
    notice('副本 ' + c.id + ' 已映射到 ' + value.bridge + '。请断网启动，核对来宾设置。')
  }
}
async function installOpenClash(c) {
  if (!snapshot || snapshot.stale) throw new Error('状态已过期，请先刷新。')
  const cached = [...snapshot.files.values()].filter((a) => a.cached === true &&
    (a.id === 'openclash-ipk' || a.id === 'openclash-apk'))
  if (!cached.length) throw new Error('请先在「依赖」中下载 OpenClash 的 IPK 或 APK。')
  const form = node('form', null, 'fields')
  const label = node('label', '选择与来宾包管理器匹配的包')
  const select = node('select')
  for (const a of cached) select.add(new Option(a.name + ' · ' + a.version, a.id))
  label.append(select)
  const submit = node('button', '开始安装', 'primary')
  submit.type = 'submit'
  form.append(label, submit)
  const done = (result) => {
    $('#modal').close()
    notice(result.installed
      ? 'OpenClash 已安装到容器 ' + (c.name || c.id) + '（' + result.manager + '）。'
      : '安装命令已执行，但未在来宾中确认到 OpenClash，请查看容器日志。', !result.installed)
    return load()
  }
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    submit.disabled = true
    try {
      const result = await post('instances/' + c.id + '/install', { artifactId: select.value })
      await done(result)
    } catch (err) {
      submit.disabled = false
      notice(err.message, true)
    }
  })
  modal('安装 OpenClash · ' + (c.name || c.id), [
    node('p', '软件包由本机服务送入容器，并使用来宾自己的包管理器安装；依赖由来宾软件源解析。25 系列使用 APK，24 系列使用 IPK。', 'muted'),
    form
  ])
}
async function exportContainer(c) {
  if (!snapshot || snapshot.stale) throw new Error('状态已过期，请先刷新。')
  const archive = await post('instances/' + c.id + '/export', {})
  notice('已生成备份 ' + archive.name + '（' + transfers.sizeLabel(archive.size) + '），可在「迁移」页下载。')
  await load()
}
async function snapshotContainer(c) {
  if (!snapshot || snapshot.stale) throw new Error('状态已过期，请先刷新。')
  const archive = await post('instances/' + c.id + '/snapshot', {})
  notice('已创建快照 ' + archive.name + '（' + transfers.sizeLabel(archive.size) + '）。')
  await load()
}
async function restoreSnapshot(c) {
  if (!snapshot || snapshot.stale) throw new Error('状态已过期，请先刷新。')
  const list = await query('lxc/archives?kind=snapshots')
  const mine = (list || []).filter((a) => a.container === c.id)
  if (!mine.length) throw new Error('该容器还没有快照。')
  const form = node('form', null, 'fields')
  const label = node('label', '选择要恢复的快照')
  const select = node('select')
  for (const a of mine) select.add(new Option(a.name + ' · ' + transfers.sizeLabel(a.size), a.name))
  label.append(select)
  const submit = node('button', '恢复并覆盖当前容器', 'primary')
  submit.type = 'submit'
  form.append(label, submit)
  form.addEventListener('submit', async (event) => {
    event.preventDefault()
    submit.disabled = true
    try {
      await post('instances/' + c.id + '/restore', { snapshot: select.value })
      $('#modal').close()
      notice('已从快照恢复容器 ' + (c.name || c.id) + '。')
      await load()
    } catch (err) {
      submit.disabled = false
      notice(err.message, true)
    }
  })
  modal('恢复快照 · ' + (c.name || c.id), [
    node('p', '恢复会覆盖该容器当前的 rootfs 与配置，请先确认已停止并已备份重要数据。', 'wait'),
    form
  ])
}
async function diagnose(c) {
  if (!snapshot || snapshot.stale) throw new Error('状态已过期，请先刷新。')
  const d = await post('instances/' + c.id + '/diagnose', {})
  const lines = [
    ['容器状态', (stateLabel[d.state] || d.state || '未确认') + (d.pid ? '（PID ' + d.pid + '）' : '')],
    ['网桥', d.bridge || '未记录'],
    ['宿主虚拟网卡', (d.veth || '未知') + (d.vethState ? '（' + d.vethState + '）' : '')],
    ['OVS 端口', d.ovsPort > 0 ? d.ovsPort + '（链路 ' + (d.ovsLink || '未知') + '）' : '未接入'],
    ['容器地址', (d.addresses || []).join('、') || '未获取'],
    ['上游网关', d.gateway || '未配置'],
    ['宿主 → 容器', d.hostToGuest === 'ok' ? '可达' : d.hostToGuest === 'failed' ? '不可达' : '未测试'],
    ['容器 → 网关', d.guestToGateway === 'ok' ? '可达' : d.guestToGateway === 'failed' ? '不可达' : '未测试']
  ]
  const body = node('dl', null, 'facts')
  for (const [label, value] of lines) body.append(node('dt', label), node('dd', value))
  const problems = d.problems || []
  modal('网络诊断 · ' + (c.name || c.id), [
    body,
    node('h3', problems.length ? '发现问题' : '未发现问题'),
    ...(problems.length ? problems.map((text) => node('p', '• ' + text, 'wait')) : [node('p', '已执行的检查未报告异常。未测试的链路和实际转发仍需核实。', 'muted')])
  ])
}
async function consolePlan(c) {
  const plan = await post('instances/' + c.id + '/console-plan')
  modal('断网初始化', [
    node('p', '用飞牛虚拟机控制台登录来宾，并更改默认密码。已有备份只核对，不运行新机脚本。', 'muted'),
    ...(!c.imported && plan.script ? [node('pre', plan.script)] : []),
    node('pre', plan.check)
  ])
}
function networkReview(c) {
  const form = node('form', null, 'fields'),
    field = node('label', '选择新的 OVS 网桥'),
    input = node('select')
  setChoices(
    input,
    bridges.map((v) => [v, v])
  )
  input.required = true
  field.append(input)
  const macLabel = node('label', 'MAC（留空保留原值）'),
    macField = node('input')
  macLabel.append(macField)
  const freshMAC = button('生成新 MAC', () => {
    const bytes = crypto.getRandomValues(new Uint8Array(5))
    macField.value = '02:' + Array.from(bytes, (n) => n.toString(16).padStart(2, '0')).join(':')
    macField.focus()
  })
  const submit = node('button', '保存映射', 'primary')
  submit.type = 'submit'
  form.append(field, macLabel, freshMAC, submit)
  form.addEventListener('submit', async (e) => {
    e.preventDefault()
    if (submit.disabled) return
    submit.disabled = true
    try {
      await act(c, 'review', { bridge: input.value, mac: macField.value })
    } catch (err) {
      notice(err.message, true)
    } finally {
      submit.disabled = !snapshot || snapshot.stale === true
    }
  })
  const source = node('dl', null, 'facts')
  for (const [name, value] of [
    ['导入副本', c.id], ['源网桥', c.bridge], ['原 MAC', c.mac],
    ['原地址配置', c.addressMode === 'dhcp' ? '上游 DHCP' : c.address]
  ]) source.append(node('dt', name), node('dd', value || '未记录'))
  modal('确认目标网桥', [
    source,
    node('p', '保存映射不会启动或接网。复用原 MAC 或 IP 前，先让源机离线。更换 MAC 不会改写来宾静态 IP，仍需断网核对 DHCP 和地址。'),
    form
  ])
}
function connect(c) {
  const wrap = node('div', null, 'checks'),
    a = node('input'),
    b = node('input')
  a.type = b.type = 'checkbox'
  const one = node('label', '已确认来宾不会分发 DHCP/RA'),
    two = node('label', '已确认 IP/MAC 不冲突')
  one.prepend(a)
  two.prepend(b)
  const next = button(
    '试接 75 秒',
    async () => {
      if (!a.checked || !b.checked) throw new Error('完成两项来宾检查后才能接入')
      await act(c, 'connect', { dhcpDisabled: true, addressChecked: true })
    },
    'primary'
  )
  wrap.append(one, two, next)
  modal('试接已有 OVS 网桥', [wrap])
}
const jobNames = { create: '创建实例', download: '下载依赖', export: '导出整机' }
let pollTimer, polling = false
const canPoll = (j) => j.status === 'running' && j.misses < 3
function track(j, subject, artifact) {
  jobs.set(j.id, { ...j, subject, artifact, misses: 0 })
  renderJobs()
  schedulePoll()
}
function schedulePoll() {
  if (!key || polling || pollTimer || ![...jobs.values()].some(canPoll)) return
  pollTimer = setTimeout(pollJobs, 1500)
}
async function pollJobs() {
  pollTimer = null
  polling = true
  const current = session
  let ended = false
  try {
    await Promise.all([...jobs.values()].filter(canPoll).map(async (job) => {
      try {
        const next = await query('jobs/' + job.id, 10000)
        if (current !== session) return
        if (next.id !== job.id || !['running', 'done', 'failed'].includes(next.status))
          throw new Error('任务状态不完整')
        jobs.set(job.id, { ...next, subject: job.subject, artifact: job.artifact, misses: 0 })
        ended ||= next.status !== 'running'
      } catch (err) {
        // A failed status lookup does not mean the server stopped its work.
        job.misses++
        job.readError = err.message
      }
    }))
    if (!key || current !== session) return
    renderJobs()
    if (ended) {
      renderExports()
      await load().catch((e) => notice(e.message, true))
    }
  } finally {
    polling = false
    schedulePoll()
  }
}
function renderJobs() {
  fileState()
  updateDownloadButtons()
  $('#jobsWrap').hidden = !jobs.size
  $('#jobs').replaceChildren(
    ...[...jobs.values()].reverse().map((j) => {
      const label = [jobNames[j.kind] || j.kind, j.subject].filter(Boolean).join(' · ')
      if (j.status === 'failed') return item(label, '失败：' + (j.error || '未提供原因'))
      if (j.status === 'done') return item(label, j.kind === 'export' ? '已生成迁移包，电脑保存结果请另行核对。' : '已完成')
      if (j.misses) {
        const retry = button('重新查询', () => {
          j.misses = 0
          renderJobs()
          schedulePoll()
        })
        return item(label, '状态未确认：' + j.readError + (canPoll(j) ? ' · 正在重试' : ''), canPoll(j) ? [] : [retry])
      }
      if (!(j.total > 0 && j.done >= 0)) return item(label, '处理中…')
      const percent = Math.min(100, Math.floor(100 * j.done / j.total))
      const row = item(label, percent === 100 ? '已传输，正在处理…' : '已传输 ' + percent + '%')
      const progress = node('progress')
      progress.max = 100
      progress.value = percent
      progress.setAttribute('aria-label', label)
      row.firstChild.append(progress)
      return row
    })
  )
}
function renderExports() {
  const label = $('#export-index')
  label.hidden = !hasArchives()
  if (label.hidden) {
    $('#exports').replaceChildren()
    return
  }
  const index = snapshot.archives
  label.classList.toggle('wait', !index)
  label.textContent = !index
    ? '服务端归档列表读取失败，请手动刷新。仅显示本次会话的导出任务和正在下载的文件。'
    : !index.exports.length
      ? '服务端暂未列出可下载的迁移包。'
      : (index.truncated ? '仅列最近 ' : '服务端列出 ') + index.exports.length +
        ' 份。按文件修改时间排序，不代表任务完成时间。请另行确认电脑上的保存结果。'
  transfers.renderExports($('#exports'), index, completedExports())
}
onForm('#loginform', async () => {
  const field = $('#key')
  const candidate = field.value.trim()
  field.value = ''
  // Mirror the manager's key-file envelope, not just the narrower FPK
  // wizard. Invalid text must not become a request header or an error echo.
  if (!/^[!-~]{32,256}$/.test(candidate)) {
    field.focus()
    throw new Error('管理密钥格式不正确。请核对应用密钥，勿填写飞牛登录密码。')
  }
  key = candidate
  field.disabled = true
  const title = $('#login-title')
  const prompt = title.textContent
  title.textContent = '正在读取状态'
  try {
    await load()
    if (!key) return
    $('#login').hidden = true
    $('.top nav').hidden = false
    $('#workspace').hidden = false
    $('#display').hidden = false
    $('#signout').hidden = false
    $('#key-help').open = false
    go('overview')
  } catch (e) {
    key = ''
    throw e
  } finally {
    title.textContent = prompt
    field.disabled = false
    if (!key) field.focus({ preventScroll: true })
  }
})
onForm('#create', async (d) => {
  const mode = d.get('addressMode')
  const data = {
    name: d.get('name'),
    bridge: d.get('bridge'),
    imageId: d.get('imageId'),
    addressMode: mode,
    mac: d.get('mac').trim(),
    memoryMiB: Number(d.get('memoryMiB')),
    vcpus: Number(d.get('vcpus'))
  }
  if (mode === 'static')
    Object.assign(data, {
      address: d.get('address').trim(),
      gateway: d.get('gateway').trim(),
      dns: d
        .get('dns')
        .split(/[,，]/)
        .map((s) => s.trim())
        .filter(Boolean)
    })
  track(await post('instances', data), data.name)
})
$('#artifactImport [name=file]').addEventListener('change', ({ target }) => {
  const name = target.files[0]?.name.toLowerCase() || ''
  $('#artifactImport [name=kind]').value =
    name.endsWith('.img.gz') ? 'local-x86-64' : name.endsWith('.img') ? 'local-raw-x86-64' : isLxc() ? 'local-rootfs-x86-64' : ''
})
onForm('#artifactImport', async (d) => {
  clearInventory()
  const path = d.get('kind')
  const result = await transfers.upload($('#artifactImport'), d.get('file'), (signal) =>
    api('dependencies/' + path + '/import', {
      method: 'POST', body: d.get('file'), signal,
      headers: { 'X-Artifact-SHA256': d.get('digest') }
    })
  )
  if (result?.imported !== true) throw new Error('未收到入库确认，请刷新核实。')
  $('#artifactImport').reset()
  notice(isLxc() ? '摘要与结构检查通过，尚未验证启动。' : '镜像摘要核对通过，尚未验证启动。')
  $('#notice').scrollIntoView({ block: 'nearest' })
  await load()
})
onForm('#import', async (d) => {
  const copy = await transfers.upload($('#import'), d.get('file'), (signal) =>
    api('import', { method: 'POST', body: d.get('file'), signal })
  )
  if (copy?.imported !== true || typeof copy.id !== 'string' || !copy.id || !copy.hold ||
      entries.some((e) => e.config.id === copy.id))
    throw new Error('导入结果未确认，请刷新核对实例，不要直接重复导入。')
  $('#import').reset()
  await load()
  if (!key) return
  go('network')
  const present = entries.find((e) => e.config.id === copy.id)
  if (!present || snapshot.instanceError)
    throw new Error('已收到导入回执，未能核对新实例。请刷新，不要重复导入。')
  notice('已导入副本 ' + copy.id + '。' + holdNote(present.config))
})
$$('[data-target]').forEach((el) => el.addEventListener('click', () => go(el.dataset.target)))
function lock(event) {
  key = ''
  session++
  generation++
  clearTimeout(pollTimer)
  clearTimeout(guestTimer)
  clearTimeout(trialTimer)
  clearTimeout(dashboardTimer)
  automatic.checked = false
  $('#freshness').hidden = true
  $('#trial-list').replaceChildren()
  $('#trial-banner').hidden = true
  pollTimer = null
  jobs.clear()
  queued.clear()
  checking?.controller.abort()
  checking = null
  review.reset(event?.type === 'pagehide')
  transfers.lock()
  info = {}
  entries = []
  bridges = []
  snapshot = lastPlan = undefined
  metric('#guest', '')
  metric('#guest-note', '')
  $('#jobsWrap').hidden = true
  $('#lxc-migration').hidden = $('#kvm-migration').hidden = true
  $('#login').hidden = false
  $$('#workspace form').forEach((form) => form.reset())
  updateAddressFields()
  $$('#modalBody, #jobs, #exports, #export-index, #move-host, #move-cache, #move-result, #move-scope, ' +
     '#addresses, #lxc-archives, #instances, #checks, #issues, #artifacts, #host, ' +
     '#file-state, #bridge-names, .link-list, #create-note, #create [name=bridge], #create [name=imageId]').forEach(
    (el) => el.replaceChildren()
  )
  $('#key').value = ''
  $$('dialog[open]').forEach((el) => el.close())
  $('#workspace').hidden = true
  $('.top nav').hidden = $('#display').hidden = $('#signout').hidden = true
}
$('#signout').addEventListener('click', () => {
  lock()
  location.reload()
})
window.addEventListener('pagehide', (event) => {
  if (authMode !== 'none') lock(event)
})
window.addEventListener('pageshow', (event) => {
  if (event.persisted) location.reload()
})
automatic.checked = true
async function bootstrap() {
  let response
  try {
    response = await fetch(apiURL('status'), {
      headers: { Accept: 'application/json' },
      credentials: 'same-origin',
      mode: 'same-origin',
      redirect: 'manual',
      cache: 'no-store'
    })
  } catch {
    $('#key-note').textContent = '无法连接应用服务，请刷新重试。'
    return
  }
  const type = (response.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase()
  if (response.ok && type === 'application/json') {
    response.body?.cancel().catch(() => {})
    authMode = 'none'
    key = 'gateway-admin'
    $('#login').hidden = true
    $('#loginform').hidden = true
    $('#key-help').hidden = true
    $('.top nav').hidden = false
    $('#workspace').hidden = false
    $('#display').hidden = false
    $('#signout').hidden = true
    try {
      await load()
      go('overview')
    } catch (e) {
      notice(e.message, true)
    }
    return
  }
  response.body?.cancel().catch(() => {})
  authMode = 'key'
  if (response.status === 403) {
    $('#login-title').textContent = '需要飞牛管理员权限'
    $('#key-note').textContent = '请用飞牛管理员账户登录后，从应用中心打开旁路由。'
    $('#loginform').hidden = true
    $('#key-help').hidden = true
  } else if (response.type === 'opaqueredirect' ||
      (response.status === 401 && type !== 'application/json') ||
      (response.ok && ['text/plain', 'text/html', 'application/xhtml+xml'].includes(type))) {
    $('#login-title').textContent = '请先登录飞牛'
    $('#key-note').textContent = '飞牛网关没有返回应用数据。请重新登录飞牛，从应用中心打开旁路由。'
    $('#loginform').hidden = true
    $('#key-help').hidden = true
  } else {
    $('#loginform').hidden = false
    $('#key-help').hidden = false
  }
}
bootstrap()
$('#close').addEventListener('click', () => $('#modal').close())
$('#refresh').addEventListener('click', () => {
  notice('')
  load().catch((e) => notice(e.message, true))
})
function updateAddressFields() {
  const dhcp = $('#create [name=addressMode]').value === 'dhcp'
  for (const field of $$('[data-static]')) {
    field.hidden = dhcp
    field.querySelector('input').disabled = dhcp
  }
}
$('#create [name=addressMode]').addEventListener('change', updateAddressFields)
