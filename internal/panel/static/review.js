'use strict'

// Deliberately separate from auto-refresh, Incus observations, the OVS
// network plan and KVM actions. No ticket, target or receipt is stored.
function localReview({ $, api, fresh }) {
  const box = $('#local-review'), check = $('#review-check'), form = $('#review-form')
  const action = $('#review-action'), ticket = $('#review-ticket'), send = $('#review-send')
  const status = $('#review-status')
  const actions = new Map([['status', '核实状态'], ['create', '关机创建'], ['start', '断网启动'], ['stop', '正常关机']])
  let request, armed, timer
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
  function reset() {
    clear()
    request?.abort()
    request = null
    box.hidden = true
    check.disabled = true
    check.removeAttribute('aria-busy')
    note('')
  }
  function render(enabled) {
    if (!enabled) return reset()
    box.hidden = false
    if (request) return
    clear()
    check.disabled = !fresh()
    note(check.disabled ? '请刷新面板后核对。' : '默认关闭。请先由本机管理员在独立终端选择实例和动作。')
  }
  function expire() {
    clear()
    note('核对已过期。请先在本机确认窗口状态。', true)
  }
  async function submit(proposal) {
    const controller = new AbortController()
    request = controller
    clear()
    check.disabled = true
    check.setAttribute('aria-busy', 'true')
    const writing = !!proposal
    const timeout = setTimeout(() => controller.abort(), writing ? 165000 : 5000)
    note(writing ? '等待本机终端核对并回读状态。请勿重复提交。' : '正在检查本机窗口…')
    try {
      const result = await api('lxc/review', {
        signal: controller.signal,
        ...(writing && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(proposal) })
      })
      if (request !== controller) return
      if (controller.signal.aborted) throw new Error()
      if (!writing) {
        if (!fresh()) return expire()
        if (result?.available === true && result.reason === 'local-review-required') {
          armed = { clock: performance.now(), wall: Date.now() }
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
        return
      }
      const state = result?.state
      if (result?.source !== 'local-terminal' || result.action !== proposal.action ||
          !['running', 'stopped'].includes(state) ||
          (proposal.action !== 'status' && state !== (proposal.action === 'start' ? 'running' : 'stopped')) ||
          !Number.isSafeInteger(result.observedAtMs) || result.observedAtMs <= 0 || result.observedAtMs > 8640000000000000)
        throw new Error()
      const when = new Date(result.observedAtMs).toLocaleString('zh-CN', { hour12: false })
      note(actions.get(result.action) + ' · 本机 ' + when + ' 回读：' + (state === 'running' ? '运行中' : '已关机') +
        '。仅限本次离线实例，不代表已联网或 OpenClash 可用。')
    } catch {
      if (request === controller) note(writing
        ? '没有收到可核实的回执。请在本机检查记录和实际状态，不要重复提交。'
        : '无法核实本机窗口，请核对管理器与本机终端。', true)
    } finally {
      clearTimeout(timeout)
      if (request === controller) {
        request = null
        check.disabled = !fresh()
        check.removeAttribute('aria-busy')
      }
    }
  }
  check.addEventListener('click', () => {
    if (!request && !box.hidden && !check.disabled && fresh()) return submit()
  })
  form.addEventListener('submit', (event) => {
    event.preventDefault()
    if (box.hidden || form.hidden || send.disabled || request || !armed) return
    const elapsed = Math.max(performance.now() - armed.clock, Date.now() - armed.wall)
    if (!fresh() || elapsed >= 30000 || Date.now() < armed.wall) return expire()
    if (!actions.has(action.value) || !/^[0-9a-f]{32}$/.test(ticket.value) || /^0+$/.test(ticket.value))
      return note('请按终端显示选择动作并填写 32 位小写票号。', true)
    return submit({ schema: 'router-offline-request/v1', ticket: ticket.value, action: action.value })
  })
  return { render, reset }
}
