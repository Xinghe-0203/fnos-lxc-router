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
const receipt = { source: 'local-terminal', action: 'start', state: 'running', observedAtMs: 1800000000000 }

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
  const sandbox = {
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
  return { ui, calls, $, check: () => $('#review-check').click(),
    send(action = 'start', nonce = ticket) {
      $('#review-action').value = action
      $('#review-ticket').value = nonce
      return $('#review-form').submit({ preventDefault() {} })
    },
    advance(ms) {
      clock += ms
      for (const [id, t] of timers) if (t.end <= clock && timers.delete(id)) t.fn()
    },
    status: () => $('#review-status').textContent }
}

test('the form is opt-in, and no hidden client field can select a target', () => {
  const page = fs.readFileSync(path.join(dir, 'index.html'), 'utf8')
  assert.match(page, /src="\.\/review\.js"[\s\S]*src="\.\/app\.js"/)
  const form = page.match(/<form id="review-form"[^>]+hidden>([\s\S]*?)<\/form>/)[1]
  assert.equal((form.match(/<input /g) || []).length, 1)
  assert.doesNotMatch(form, /name=|value="(force|attach|delete|restore|exec)"/)
  assert.match(form, /id="review-send" disabled/)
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
test('four actions submit one exact canonical proposal only and clear the UI ticket', async () => {
  for (const [action, state] of [['status', 'running'], ['create', 'stopped'], ['start', 'running'], ['stop', 'stopped']]) {
    const f = fixture(candidate, { ...receipt, action, state })
    await f.check()
    await f.send('not-an-action')
    await f.send(action, '0'.repeat(32))
    await f.send(action)
    assert.equal(f.$('#review-ticket').value, '')
    assert.equal(f.$('#review-form').hidden, true)
    assert.match(f.status(), /本机.*回读/)
    assert.doesNotMatch(f.status(), new RegExp(ticket))
    await f.send(action)
    assert.equal(f.calls.length, 2)
    const { name, opts } = f.calls[1]
    assert.equal(name, 'lxc/review')
    assert.equal(opts.method, 'POST')
    assert.equal(opts.body, JSON.stringify({ schema: 'router-offline-request/v1', ticket, action }))
  }
})
test('a lost, contradictory or invalid receipt is never success and is not retried', async () => {
  for (const data of [null, new Error('private'), { ...receipt, source: 'operator-snapshot' },
    { ...receipt, action: 'stop' }, { ...receipt, state: 'stopped' }, { ...receipt, observedAtMs: -1 }]) {
    const f = fixture(candidate, data)
    await f.check()
    await f.send()
    assert.match(f.status(), /不要重复提交/)
    assert.doesNotMatch(f.status(), /private/)
    f.advance(300000)
    assert.equal(f.calls.length, 2)
  }
})
test('expiry, duplicate submit and page lock cannot revive a review', async () => {
  const old = fixture(candidate)
  await old.check()
  old.advance(30000)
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
