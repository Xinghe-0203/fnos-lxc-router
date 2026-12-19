'use strict'

// Lifecycle reports are independent of Incus snapshots, KVM and network
// plans. Refreshing can only read a correlated result, never replay a POST.
function localReview({ $, api, fresh }) {
  const box = $('#local-review'), check = $('#review-check'), form = $('#review-form')
  const action = $('#review-action'), ticket = $('#review-ticket'), send = $('#review-send')
  const status = $('#review-status'), recovery = $('#review-recovery')
  const read = $('#review-read'), finish = $('#review-finish')
  const actions = new Map([
    ['prepared', { label: '核实待用盘', states: ['disk-verified'] }],
    ['status', { label: '核实状态', states: ['running', 'stopped'] }],
    ['create', { label: '关机创建', states: ['stopped'] }],
    ['start', { label: '断网启动', states: ['running'] }],
    ['stop', { label: '正常关机', states: ['stopped'] }]
  ])
  const storageKey = 'fnos-router.offline-attempt.v1'
  const valid = (s) => typeof s === 'string' && /^[0-9a-f]{32}$/.test(s) && !/^0+$/.test(s)
  const stamp = () => ({ clock: performance.now(), wall: Date.now() })
  const age = (at) => Date.now() < at.wall ? Infinity : Math.max(performance.now() - at.clock, Date.now() - at.wall)
  let request, armed, timer, attempt, loaded
  function note(message, bad = false) {
    status.textContent = message
    status.className = bad ? 'bad' : 'caption'
  }
  function clear() {
    clearTimeout(timer)
    armed = null
    form.hidden = true
    send.disabled = true
    ticket.value = action.value = ''
  }
  // Keep only a random correlation number, selected verb and time in
  // this tab. Neither ticket, key, target nor observation is stored.
  function forget() {
    attempt = null
    try { sessionStorage.removeItem(storageKey) } catch {}
  }
  function restore() {
    try {
      const v = JSON.parse(sessionStorage.getItem(storageKey))
      if (valid(v?.id) && actions.has(v.action) && Number.isSafeInteger(v.wall) && v.wall > 0)
        return { id: v.id, action: v.action, wall: v.wall, clock: performance.now() }
    } catch {}
    return null
  }
  function controls() {
    check.disabled = !!request || !!attempt || !fresh()
    if (request) check.setAttribute('aria-busy', 'true')
    else check.removeAttribute('aria-busy')
    recovery.hidden = !attempt || !!request || !attempt.uncertain
    read.disabled = recovery.hidden || age(attempt) >= 220000
    finish.disabled = recovery.hidden
  }
  function reset(preserveLookup = false) {
    clear()
    request?.abort()
    request = null
    if (!preserveLookup) forget()
    loaded = false
    attempt = null
    box.hidden = recovery.hidden = true
    check.disabled = read.disabled = finish.disabled = true
    check.removeAttribute('aria-busy')
    note('')
  }
  function render(enabled) {
    if (!enabled) return reset(true)
    box.hidden = false
    if (!loaded) {
      loaded = true
      attempt = restore()
      if (attempt) return run('read')
    }
    if (!fresh() && armed) expire()
    if (!status.textContent)
      note(!fresh() ? '请刷新面板后核对。' : '默认关闭。请先由本机管理员在独立终端选择待用盘或实例和动作。')
    controls()
  }
  function expire() {
    clear()
    note('核对已过期。请先在本机确认窗口状态。', true)
  }
  function uncertain() {
    attempt.uncertain = true
    note(actions.get(attempt.action).label + ' · 没有收到可核实的回执。请在本机检查记录和实际状态，不要重复提交。', true)
  }
  function windowResult(result) {
    if (!fresh()) return expire()
    if (result?.available === true && result.reason === 'local-review-required') {
      armed = stamp()
      timer = setTimeout(expire, 30000)
      form.hidden = false
      send.disabled = false
      note('发现候选窗口，尚未授权。请选择与本机相同的动作，输入票号，再回到终端确认。')
      action.focus()
    } else if (result?.available === false && result.reason === 'not-configured') {
      note('未发现本机窗口。请先由管理员启动单次核对工具。')
    } else if (result?.available === false && result.reason === 'busy') {
      note('核对进行中。请先在本机确认上一次结果。')
    } else note('无法核实本机窗口的归属或有效期，请联系管理员。', true)
  }
  function outcome(result, mode, since) {
    if (result?.operation !== attempt.id || result.action !== attempt.action) return uncertain()
    const { label, states } = actions.get(attempt.action)
    if (mode === 'send' || result.phase !== 'observed') {
      if (Object.keys(result).length !== 3) return uncertain()
      if (mode === 'read' && result.phase === 'not-submitted') {
        forget()
        return note(label + ' · 管理器未能向本机终端发送请求。请先核实窗口和身份。', true)
      }
      if ((mode === 'send' ? result.phase !== 'accepted' : result.phase !== 'pending') ||
          age(attempt) >= 165000) return uncertain()
      attempt.uncertain = false
      note(label + ' · 管理器已受理，等待本机终端核对和回读。请勿重复提交。')
      timer = setTimeout(() => run('read'), 1500)
      return
    }
    const { state, observedAtMs, checkedAtMs } = result
    const remaining = 30000 - (checkedAtMs - observedAtMs) - Math.ceil(age(since))
    if (Object.keys(result).length !== 7 || result.source !== 'local-terminal' ||
        !states.includes(state) ||
        !Number.isSafeInteger(observedAtMs) || observedAtMs <= 0 || !Number.isSafeInteger(checkedAtMs) ||
        checkedAtMs < observedAtMs || checkedAtMs > 8640000000000000 || remaining <= 0) return uncertain()
    const when = new Date(observedAtMs).toLocaleString('zh-CN', { hour12: false })
    forget()
    const detail = state === 'disk-verified'
      ? '待用盘与本机记录相符。本次未创建或启动实例，不代表迁移已完成。'
      : (state === 'running' ? '运行中' : '已关机') + '。仅限本次断网实例，不代表已联网或 OpenClash 可用。'
    note(label + ' · 本机 ' + when + ' 回读：' + detail)
    timer = setTimeout(() => note('回执已过期。请由本机管理员发起新的状态核实。'), remaining)
  }
  async function run(mode, body) {
    if (request || box.hidden) return
    clear()
    if (attempt && age(attempt) >= 220000) {
      uncertain()
      return controls()
    }
    const controller = new AbortController(), since = stamp()
    request = controller
    controls()
    const timeout = setTimeout(() => controller.abort(), 5000)
    const checking = mode === 'check', writing = mode === 'send'
    note(checking ? '正在检查本机窗口…' : writing ? '正在提交单次核对…' : '正在读取本次回执，不会再次提交。')
    try {
      const path = checking ? 'lxc/review' : 'lxc/offline/' + (writing ? attempt.action : 'result')
      const result = await api(path, {
        signal: controller.signal,
        ...(!checking && { headers: { 'X-Fnos-Operation': attempt.id, ...(writing && { 'Content-Type': 'application/json' }) } }),
        ...(writing && { method: 'POST', body })
      })
      if (request !== controller) return
      if (controller.signal.aborted) throw new Error()
      if (checking) windowResult(result)
      else outcome(result, mode, since)
    } catch {
      if (request === controller) {
        if (attempt) uncertain()
        else note('无法核实本机窗口，请核对管理器与本机终端。', true)
      }
    } finally {
      clearTimeout(timeout)
      if (request === controller) {
        request = null
        controls()
      }
    }
  }
  check.addEventListener('click', () => {
    if (!request && !attempt && !box.hidden && !check.disabled && fresh()) return run('check')
  })
  read.addEventListener('click', () => {
    if (!request && attempt && !box.hidden && !read.disabled) return run('read')
  })
  finish.addEventListener('click', () => {
    if (request || !attempt || box.hidden || finish.disabled) return
    forget()
    note('已结束本页查询。以本机记录为准，关闭查询不会撤销已经提交的操作。')
    controls()
  })
  form.addEventListener('submit', (event) => {
    event.preventDefault()
    if (box.hidden || form.hidden || send.disabled || request || attempt || !armed) return
    if (!fresh() || age(armed) >= 30000) return expire()
    if (!actions.has(action.value) || !valid(ticket.value))
      return note('请按终端显示选择动作并填写 32 位小写票号。', true)
    let id
    try { id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (n) => n.toString(16).padStart(2, '0')).join('') } catch {}
    if (!valid(id) || id === ticket.value) {
      clear()
      return note('不能生成独立请求编号，未提交本次操作。', true)
    }
    attempt = { id, action: action.value, ...stamp() }
    try {
      const lookup = JSON.stringify({ id, action: attempt.action, wall: attempt.wall })
      sessionStorage.setItem(storageKey, lookup)
      if (sessionStorage.getItem(storageKey) !== lookup) throw new Error()
    } catch {
      forget()
      clear()
      return note('无法在本标签页保存查询编号，未提交本次操作。请允许临时会话存储。', true)
    }
    return run('send', JSON.stringify({ schema: 'router-offline-request/v1', ticket: ticket.value, action: action.value }))
  })
  return { render, reset }
}
