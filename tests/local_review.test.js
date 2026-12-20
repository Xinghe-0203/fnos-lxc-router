'use strict'
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')
const dir = path.join(__dirname, '../internal/panel/static')
const code = fs.readFileSync(path.join(dir, 'review.js'), 'utf8')
const ticket = '0123456789abcdef0123456789abcdef'
const candidate = { available: true, reason: 'local-review-required' }
const operation = '12'.repeat(16)
const ack = { operation, phase: 'accepted', action: 'start' }
const receipt = { ...ack, phase: 'observed', source: 'local-terminal', state: 'running',
  observedAtMs: 1800000000000, checkedAtMs: 1800000000100 }

// Production view, synthetic document nodes and bounded clock. Neither an
// actual gateway nor a browser or privilege fixture is needed.
function fixture(...responses) {
  const elements = new Map(), calls = [], timers = new Map()
  let clock = 0, seq = 0
  function $(id) {
    if (!elements.has(id)) elements.set(id, {
      id, value: '', textContent: '', disabled: false, hidden: true,
      addEventListener(type, fn) { this[type] = fn }, focus() {}, setAttribute() {}, removeAttribute() {}
    })
    return elements.get(id)
  }
  const store = new Map()
  const sandbox = {
    crypto: { getRandomValues(bytes) { return bytes.fill(0x12) } },
    sessionStorage: {
      setItem(k, v) { store.set(k, v) }, getItem(k) { return store.get(k) || null }, removeItem(k) { store.delete(k) }
    },
    AbortController, performance: { now: () => clock },
    setTimeout(fn, ms) { timers.set(++seq, { fn, end: clock + ms }); return seq },
    clearTimeout(n) { timers.delete(n) }
  }
  vm.runInNewContext(code, sandbox)
  const ui = sandbox.localReview({ $, api: async (name, opts) => {
    calls.push({ name, opts })
    const next = responses.shift()
    if (next instanceof Error) throw next
    return next
  }, fresh: () => true })
  ui.render(true)
  return { ui, calls, $, store, sandbox, check: () => $('#review-check').click(),
    send(action = 'start', nonce = ticket) {
      $('#review-action').value = action
      $('#review-ticket').value = nonce
      return $('#review-form').submit({ preventDefault() {} })
    },
    async advance(ms) {
      clock += ms
      for (const [id, t] of timers) if (t.end <= clock && timers.delete(id)) await t.fn()
    },
    status: () => $('#review-status').textContent }
}

test('the form is opt-in, and no hidden client field can select a target', () => {
  const page = fs.readFileSync(path.join(dir, 'index.html'), 'utf8') + fs.readFileSync(path.join(__dirname, '../frontend/App.html'), 'utf8')
  assert.match(page, /src="\.\/review\.js"[\s\S]*src="\.\/app\.js"/)
  const form = page.match(/<form id="review-form"[^>]+hidden>([\s\S]*?)<\/form>/)[1]
  assert.equal((form.match(/<input /g) || []).length, 1)
  assert.doesNotMatch(form, /name=|value="(force|attach|delete|restore|exec)"/)
  assert.match(form, /id="review-send" disabled/)
  assert.match(form, /<option value="prepared">核实待用盘<\/option>/)
  assert.match(page, /id="move-recheck" hidden>[\s\S]*?data-target="network">前往单次核对/)
})
test('absent, busy, malformed and inconsistent observations do not arm the form', async () => {
  for (const data of [null, { available: false, reason: 'busy' }, { available: false, reason: 'not-configured' },
    { available: true, reason: 'busy' }, { available: 1, reason: 'local-review-required' }, new Error('private')]) {
    const f = fixture(data)
    assert.equal(f.calls.length, 0)
    await f.check()
    await f.send()
    assert.equal(f.calls.length, 1)
    assert.equal(f.$('#review-form').hidden, true)
    assert.doesNotMatch(f.status(), /private/)
  }
})
test('four lifecycle actions submit one exact canonical proposal only and clear the UI ticket', async () => {
  for (const [action, state] of [['status', 'running'], ['create', 'stopped'], ['start', 'running'], ['stop', 'stopped']]) {
    const f = fixture(candidate, { ...ack, action }, { ...receipt, action, state })
    await f.check()
    await f.send('not-an-action')
    await f.send(action, '0'.repeat(32))
    await f.send(action)
    assert.equal(f.$('#review-ticket').value, '')
    assert.equal(f.$('#review-form').hidden, true)
    assert.match(f.status(), /已受理/)
    assert.doesNotMatch(f.status(), /运行中|已关机/)
    await f.advance(1500)
    assert.match(f.status(), /本机.*回读/)
    assert.match(f.status(), state === 'running' ? /运行中/ : /已关机/)
    assert.equal(f.store.size, 0)
    assert.doesNotMatch(f.status(), new RegExp(ticket))
    await f.send(action)
    assert.equal(f.calls.length, 3)
    const { name, opts } = f.calls[1]
    assert.equal(name, 'lxc/offline/' + action)
    assert.equal(opts.headers['X-Fnos-Operation'], operation)
    assert.equal(f.calls[2].name, 'lxc/offline/result')
    assert.equal(f.calls[2].opts.method, undefined)
    assert.equal(f.calls[2].opts.body, undefined)
    assert.equal(f.calls[2].opts.headers['X-Fnos-Operation'], operation)
    assert.equal(opts.method, 'POST')
    assert.equal(opts.body, JSON.stringify({ schema: 'router-offline-request/v1', ticket, action }))
  }
})
test('a lost, contradictory or invalid receipt is never success and is not retried', async () => {
  for (const data of [null, new Error('private'), { ...receipt, source: 'operator-snapshot' },
    { ...receipt, action: 'stop' }, { ...receipt, state: 'stopped' }, { ...receipt, observedAtMs: -1 },
    { ...receipt, checkedAtMs: receipt.observedAtMs - 1 }, { ...receipt, checkedAtMs: receipt.observedAtMs + 30000 },
    { ...receipt, operation: 'ab'.repeat(16) }, { ...receipt, phase: 'pending' }, { ...receipt, extra: 'private' },
    { ...ack, phase: 'unknown' }]) {
    const f = fixture(candidate, ack, data)
    await f.check()
    await f.send()
    await f.advance(1500)
    assert.match(f.status(), /不要重复提交/)
    assert.doesNotMatch(f.status(), /private/)
    await f.advance(300000)
    assert.equal(f.calls.length, 3)
  }
})
test('expiry, duplicate submit and page lock cannot revive a review', async () => {
  const old = fixture(candidate)
  await old.check()
  await old.advance(30000)
  await old.send()
  assert.equal(old.calls.length, 1)
  assert.match(old.status(), /过期/)
  let finish
  const f = fixture(candidate, new Promise((resolve) => { finish = resolve }))
  await f.check()
  const pending = f.send()
  await f.send()
  assert.equal(f.calls.length, 2)
  f.ui.reset()
  assert.equal(f.calls[1].opts.signal.aborted, true)
  finish(receipt)
  await pending
  assert.equal(f.status(), '')
  assert.equal(f.$('#local-review').hidden, true)
})

test('a lost admission is recovered after reload with only the tab lookup, never the ticket or another POST', async () => {
  const f = fixture(candidate, new Error('private'), { ...ack, phase: 'pending' }, receipt)
  await f.check()
  await f.send()
  assert.match(f.status(), /不要重复提交/)
  assert.doesNotMatch(f.status(), /private|运行中/)
  assert.equal(f.store.size, 1)
  assert.doesNotMatch(JSON.stringify([...f.store]), new RegExp(ticket + '|private|running|stopped|管理密钥'))
  f.ui.reset(true)
  await f.ui.render(true)
  assert.match(f.status(), /已受理/)
  await f.ui.render(true)
  await f.send('stop')
  await f.check()
  await f.advance(1500)
  assert.match(f.status(), /运行中/)
  assert.equal(f.calls.length, 4)
  assert.deepEqual(f.calls.map((c) => c.name), ['lxc/review', 'lxc/offline/start', 'lxc/offline/result', 'lxc/offline/result'])
  assert.equal(f.calls.filter((c) => c.opts.method === 'POST').length, 1)
  assert.equal(f.store.size, 0)
  await f.ui.render(true)
  assert.match(f.status(), /运行中/)
  await f.advance(29900)
  assert.match(f.status(), /过期/)
  assert.doesNotMatch(f.status(), /运行中/)
})
test('only a read can recover a matching result; a mutation response alone can never establish success', async () => {
  for (const bad of [receipt, null, { ...ack, action: 'stop' }, { ...ack, operation: 'ad'.repeat(16) }]) {
    const f = fixture(candidate, bad, receipt)
    await f.check()
    await f.send()
    assert.match(f.status(), /不要重复提交/)
    assert.doesNotMatch(f.status(), /运行中/)
    assert.equal(f.$('#review-read').disabled, false)
    await f.$('#review-read').click()
    assert.match(f.status(), /运行中/)
    assert.equal(f.calls[2].name, 'lxc/offline/result')
    assert.equal(f.calls[2].opts.method, undefined)
    assert.equal(f.calls.length, 3)
  }
})
test('expired readback in transit, missing terminal, lost stream and lookup expiration do not imply state', async () => {
  let resolve
  const f = fixture(candidate, ack, new Promise((done) => { resolve = done }), { ...ack, phase: 'not-submitted' })
  await f.check()
  await f.send()
  const reading = f.advance(1500)
  await f.advance(3500)
  resolve({ ...receipt, checkedAtMs: receipt.observedAtMs + 27000 })
  await reading
  assert.match(f.status(), /不要重复提交/)
  await f.$('#review-read').click()
  assert.match(f.status(), /未能向本机终端发送/)
  assert.doesNotMatch(f.status(), /运行中/)
  assert.equal(f.store.size, 0)
  const old = fixture(candidate, new Error('unknown'))
  await old.check()
  await old.send()
  await old.advance(221000)
  await old.$('#review-read').click()
  assert.equal(old.calls.length, 2)
  assert.equal(old.$('#review-read').disabled, true)
  await old.$('#review-finish').click()
  assert.equal(old.store.size, 0)
  assert.match(old.status(), /不会撤销/)
  assert.equal(old.calls.length, 2)
})
test('an independent random lookup and temporary storage are required before any mutation', async () => {
  for (const mode of ['entropy', 'storage', 'ticket']) {
    const f = fixture(candidate)
    if (mode === 'entropy') f.sandbox.crypto = undefined
    if (mode === 'storage') f.sandbox.sessionStorage = undefined
    await f.check()
    await f.send('start', mode === 'ticket' ? operation : ticket)
    assert.match(f.status(), /未提交/)
    assert.equal(f.calls.length, 1)
    assert.equal(f.$('#review-ticket').value, '')
  }
})
test('explicit locking forgets even a pending operation and aborted reads cannot repopulate it', async () => {
  let resolve
  const f = fixture(candidate, ack, new Promise((done) => { resolve = done }))
  await f.check()
  await f.send()
  const reading = f.advance(1500)
  f.ui.reset()
  assert.equal(f.store.size, 0)
  assert.equal(f.calls[2].opts.signal.aborted, true)
  resolve(receipt)
  await reading
  await f.ui.render(true)
  assert.equal(f.calls.length, 3)
  assert.doesNotMatch(f.status(), /运行中|已关机/)
})

test('a disk check is a bounded observation, not a restore, a running guest or an approval', async () => {
  const action = 'prepared'
  for (const state of ['disk-verified', 'running', 'stopped', 'restored', 'prepared-only', null]) {
    const f = fixture(candidate, { ...ack, action }, { ...receipt, action, state })
    await f.check()
    await f.send(action)
    assert.equal(f.$('#review-ticket').value, '')
    assert.equal(f.calls[1].name, 'lxc/offline/prepared')
    assert.equal(f.calls[1].opts.body, JSON.stringify({ schema: 'router-offline-request/v1', ticket, action }))
    assert.match(f.status(), /已受理/)
    assert.doesNotMatch(f.status(), /相符/)
    await f.advance(1500)
    assert.equal(f.calls[2].name, 'lxc/offline/result')
    assert.equal(f.calls[2].opts.body, undefined)
    assert.doesNotMatch(f.status(), /运行中|已关机/)
    if (state === 'disk-verified') {
      assert.match(f.status(), /待用盘与本机记录相符.*本次未创建或启动实例.*不代表迁移已完成/)
      assert.equal(f.store.size, 0)
      await f.advance(30000)
      assert.match(f.status(), /过期/)
      assert.doesNotMatch(f.status(), /相符/)
    } else assert.match(f.status(), /不要重复提交/)
    assert.equal(f.calls.length, 3)
  }
  for (const action of ['create', 'start', 'stop', 'status']) {
    const f = fixture(candidate, { ...ack, action }, { ...receipt, action, state: 'disk-verified' })
    await f.check()
    await f.send(action)
    await f.advance(1500)
    assert.match(f.status(), /不要重复提交/)
  }
})
