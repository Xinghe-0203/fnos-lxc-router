// Offline unit tests for panel callbacks. No sockets, external modules or
// guest data. This is not a physical browser, fnOS or download test.
'use strict'
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')
const app = fs.readFileSync(path.join(__dirname, '../internal/panel/static/app.js'), 'utf8')
const block = (start, end) => {
  const lo = app.indexOf(start), hi = app.indexOf(end, lo)
  assert.ok(lo >= 0 && hi > lo)
  return app.slice(lo, hi)
}
const source = block('const queued = ', 'async function verifyArtifact(') +
  block('const ruby24ID = ', 'function renderArtifacts(')
function setup() {
  const rows = Array.from({ length: 11 }, (_, i) => ({
    id: 'owrt24-' + i, kind: 'package', arch: 'x86_64', format: 'ipk', name: 'ruby-' + i,
    version: 'fixture', sha256: 'a'.repeat(64), size: 123, cached: false
  }))
  const report = () => ({
    scope: 'openwrt-24.10.8-ruby-cache-only',
    indexSHA256: 'ed5bd9e01b991092231b411ea8fabb93bdb8ba557890a087bf8296398d97da65',
    files: rows.map(({ id, size, sha256 }) => ({ id, size, sha256, state: 'matched' }))
  })
  const buttons = [], messages = [], calls = []
  const ctx = {
    session: 1, jobs: new Map(), snapshot: { files: new Map(rows.map((a) => [a.id, a])) },
    info: { demo: false }, minute: 60000, snapshotAge: () => 0, isLxc: () => true,
    setTimeout, clearTimeout, AbortController,
    $: () => ({ scrollIntoView() {} }), $$: (s) => s.endsWith('[data-ruby]') ? buttons : [],
    notice: (...m) => messages.push(m), transfers: { sizeLabel: String }, cacheLabel: () => '未见缓存',
    node: (tag, text) => ({ tag, text, dataset: {}, children: [], append(...els) { this.children.push(...els) } }),
    button: (text, click) => { const b = { dataset: {}, text, click }; buttons.push(b); return b },
    item: (heading) => ({ heading }),
    track: (job, name, artifact) => ctx.jobs.set(job.id, { ...job, name, artifact }),
    api: (url, opts) => new Promise((resolve) => calls.push({ url, opts, resolve }))
  }
  vm.runInNewContext(source, ctx)
  return { ctx, rows, report, buttons, messages, calls }
}
test('no implicit fetch; only explicit POST and no override; no duplicate pending request', async () => {
  const { ctx, rows, buttons, calls } = setup()
  ctx.ruby24Row(rows, new Set())
  assert.equal(calls.length, 0)
  assert.equal(buttons.length, 2)
  const wait = buttons[1].click()
  assert.ok(buttons.every((b) => b.disabled))
  await assert.rejects(buttons[0].click())
  assert.equal(calls.length, 1)
  const call = calls[0]
  assert.equal(call.url, 'dependency-sets/openwrt-24-ruby/download')
  assert.equal(call.opts.method, 'POST')
  assert.equal(call.opts.body, undefined)
  call.resolve({ kind: 'download', status: 'running', id: 'b'.repeat(24) })
  await wait
  assert.equal(ctx.jobs.size, 1)
  assert.ok(buttons.every((b) => b.disabled))
})
test('file errors and missing files displayed separately; different digest, duplicate or renamed entries rejected', async () => {
  const { ctx, rows, report, buttons, messages, calls } = setup()
  ctx.ruby24Row(rows, new Set())
  const wait = buttons[0].click()
  const value = report()
  value.files[1].state = 'missing'
  value.files[2].state = 'mismatch'
  value.files[3].state = 'unreadable'
  assert.equal(calls[0].url, 'dependency-sets/openwrt-24-ruby/verify')
  calls[0].resolve(value)
  await wait
  assert.match(messages.at(-1)[0], /8\/11.*缺少：ruby-1.*不符或不可读：ruby-2、ruby-3.*不代表已安装/)
  assert.equal(messages.at(-1)[1], true)
  for (const change of [
    (r) => r.files.pop(), (r) => { r.files[0] = r.files[1] }, (r) => { r.files[3].state = 'installed' },
    (r) => { r.files[1].sha256 = '0'.repeat(64) }, (r) => { r.indexSHA256 = '0'.repeat(64) },
    (r) => { r.indexSHA256 = 'd514510e932913770a98ec72d04d20321985ac807e3504daf3cce74dc2d3977a' }
  ]) {
    const r = report()
    change(r)
    assert.throws(() => ctx.ruby24Notice(r, rows), /与清单不符/)
  }
  ctx.ruby24Notice(report(), rows)
  assert.match(messages.at(-1)[0], /11\/11.*不代表已安装/)
})
test('demo, incomplete catalog, stale or replaced session cannot silently act', async () => {
  const { ctx, rows, report, buttons, messages, calls } = setup()
  assert.match(ctx.ruby24Row(rows.slice(1), new Set()).heading, /不完整/)
  ctx.info.demo = true
  ctx.ruby24Row(rows, new Set())
  assert.equal(buttons.length, 0)
  ctx.info.demo = false
  ctx.ruby24Row(rows, new Set())
  ctx.snapshot.stale = true
  await assert.rejects(buttons[1].click())
  assert.equal(calls.length, 0)
  ctx.snapshot.stale = false
  const wait = buttons[0].click()
  ctx.session++
  calls[0].resolve(report())
  await wait
  assert.equal(messages.filter(([m]) => !!m).length, 0)
})
