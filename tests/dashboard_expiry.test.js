// The real dashboard callbacks with synthetic DOM nodes and a controllable clock.
// No browser, router process, listener, OVS connection or live host is needed.
'use strict'
const { test } = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')
const dir = path.join(__dirname, '../internal/panel/static')
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8')
const block = (start, end) => {
  const a = app.indexOf(start), b = app.indexOf(end, a)
  assert.ok(a >= 0 && b > a)
  return app.slice(a, b)
}
const source = fs.readFileSync(path.join(dir, 'network.js'), 'utf8') +
  block('function setChoices(', 'function active(') +
  block('function metric(', 'function currentChecks(') +
  block('function visibleLinks(', 'const queued = ') +
  block('function localBackendFacts(', 'function overview()') +
  block('function markOutdated(', "automatic.addEventListener(")

class Element {
  constructor(text, value) {
    this.children = []
    this.textContent = text
    this.value = value
    this.parts = new Map()
    this.classList = { contains: () => false }
  }
  get childElementCount() { return this.children.length }
  get textContent() { return this.text + this.children.map(c => c.textContent).join('') }
  set textContent(text) { this.text = text ?? ''; this.children = [] }
  append(...children) { this.children.push(...children) }
  add(child) { this.append(child) }
  replaceChildren(...children) { this.children = children; this.value = children[0]?.value ?? '' }
  querySelector(key) {
    if (!this.parts.has(key)) this.parts.set(key, new Element())
    return this.parts.get(key)
  }
  setAttribute() {}
}

function fixture() {
  const root = new Element(), $ = key => root.querySelector(key)
  const up = { bridge: 'lan', status: 'up', operState: 'up', carrier: 'on', mtu: 1500 }
  const ctx = {
    $, $$: () => [], Option: Element, node: (_, text) => new Element(text),
    key: true, minute: 60000, automatic: { checked: false }, document: { hidden: false },
    dashboardTimer: null, clearTimeout() {}, setTimeout: (cb, ms) => ({ cb, ms }),
    snapshotAge: () => ctx.age, info: { runtime: 'lxc', demo: false, report: { bridgeLinks: [up] } },
    bridges: ['lan'], review: { render() {} }, renderGuest() {}, fileState() {},
    renderMoveCache() {}, updateDownloadButtons() {}
  }
  vm.runInNewContext(source, ctx)
  ctx.network = ctx.networkView(ctx.node)
  const choice = $('#create [name=bridge]'), list = $('#links').querySelector('.link-list')
  function refresh() {
    ctx.snapshot = { links: ctx.visibleLinks() }
    ctx.chooseBridges()
    ctx.metric('#bridge-count', '1 个可见')
    ctx.facts('#move-host', [['必查项', '2 / 2 项通过'], ['OVS 网桥', '1 个可见']])
    assert.match(list.textContent, /宿主接口已启用/)
    assert.match(list.textContent, /有载波/)
  }
  refresh()
  choice.value = 'lan'
  function checkExpired() {
    // Expiry no longer wipes the last verified evidence: it shows a banner,
    // gates mutations and keeps the previously observed link labels.
    assert.equal($('#bridge-count').textContent, '1 个可见')
    assert.match(list.textContent, /宿主接口已启用/)
    assert.match(list.textContent, /有载波/)
    assert.equal(choice.value, 'lan')
    assert.doesNotMatch(choice.textContent, /待核实/)
    assert.match($('#move-host').textContent, /个可见|项通过/)
    refresh()
    assert.equal(choice.value, 'lan')
  }
  return { ctx, $, checkExpired }
}

test('failed refresh keeps the last verified OVS evidence and the selected bridge', () => {
  const { ctx, checkExpired } = fixture()
  ctx.snapshot.stale = true
  ctx.markOutdated()
  ctx.markOutdated()
  checkExpired()
})

test('a pending refresh retries on a bounded timer', () => {
  const { ctx, $, checkExpired } = fixture()
  ctx.age = 119000
  $('#refresh').disabled = true
  ctx.scheduleDashboard()
  assert.equal(ctx.dashboardTimer?.ms, 5000)
  ctx.age = 120000
  ctx.dashboardTimer.cb()
  checkExpired()
})

test('idle expiry at two minutes marks data outdated without wiping labels', () => {
  const { ctx, checkExpired } = fixture()
  ctx.age = 120000
  ctx.scheduleDashboard()
  checkExpired()
})

test('root backend status is scoped, invalidated on refresh failure, and never treated as runtime readiness', () => {
  const { ctx, $ } = fixture()
  const facts = ctx.localBackendFacts
  const observed = { scope: 'local-preflight-only', state: 'observed', evidence: {
    lxcInstalled: true, ovsInstalled: true, storageReady: true
  } }
  assert.match(JSON.stringify(facts(observed, false)), /已响应（只读预检）/)
  assert.doesNotMatch(JSON.stringify(facts(observed, true)), /已响应|通过|可见/)
  assert.match(JSON.stringify(facts({ ...observed, state: 'unavailable' }, false)), /未确认可用/)
  assert.match(JSON.stringify(facts({ ...observed, evidence: { lxcInstalled: true } }, false)), /未确认可用/)
  assert.equal(facts({ ...observed, scope: 'unexpected' }, false).length, 0)
  ctx.info.localBackend = observed
  ctx.info.report.checks = []
  ctx.info.report.arch = 'amd64'
  ctx.lxcBackend = () => '未确认'
  ctx.currentChecks = () => []
  ctx.overviewHost()
  assert.match($('#host').textContent, /已响应（只读预检）/)
  ctx.markOutdated()
  assert.match($('#host').textContent, /待刷新/)
  assert.doesNotMatch($('#host').textContent, /已响应|可见|通过/)
})

test('LXC creation accepts a cached disk alone and blocks writes after expiry', async () => {
  const ctx = { isLxc: () => true, minute: 60000, snapshotAge: () => ctx.age,
    snapshot: { lxcControl: true }, age: 119999, api: async () => 'sent' }
  vm.runInNewContext(block('function requireFreshLxc(', 'function onForm(') +
    block('function isInstanceImage(', 'function renderArtifacts('), ctx)
  assert.deepEqual(['image', 'rootfs', 'package'].map(kind => ctx.isInstanceImage({ kind })), [true, true, false])
  assert.equal(await ctx.post('instances'), 'sent')
  ctx.age++
  for (const path of ['instances', 'instances/test/remove', 'instances/test/restore', 'lxc/snapshots/delete', 'lxc/exports/delete'])
    assert.throws(() => ctx.post(path), /刷新/)
  ctx.age = 1
  ctx.snapshot.stale = true
  assert.throws(() => ctx.requireFreshLxc(), /刷新/)
})

test('overview counts all local containers and identifies old samples', () => {
  const ctx = { isLxc: () => true, snapshot: { lxcControl: true }, info: {}, clearTimeout() {},
    entries: ['stopped', 'running', 'unknown'].map(state => ({ state })),
    metric: (key, value) => { ctx[key] = value } }
  vm.runInNewContext(block('let guestTimer', 'function localBackendFacts('), ctx)
  ctx.renderGuest()
  assert.equal(ctx['#guest'], '1 / 3')
  assert.match(ctx['#guest-note'], /已停止 1 · 待核实 1/)
  ctx.snapshot.outdated = true
  ctx.renderGuest()
  assert.match(ctx['#guest-note'], /上次采集/)
})

test('storage warning differentiates missing, empty and low volumes', () => {
  const ctx = { transfers: { sizeLabel: (n) => n + ' B' } }
  vm.runInNewContext(block('function archiveSummary(', 'function renderStorage('), ctx)
  assert.equal(ctx.spaceState(undefined, 10), 'unknown')
  assert.equal(ctx.spaceState({ total: 1000, available: 10 }, 10), 'blocked')
  assert.equal(ctx.spaceState({ total: 1000, available: 120 }, 10), 'low')
  assert.equal(ctx.spaceState({ total: 1000, available: 200 }, 10), 'ok')
  assert.equal(ctx.spaceText({ available: 0 }), '0 B')
  assert.match(ctx.archiveSummary(null), /失败/)
  assert.match(ctx.archiveSummary([]), /暂无/)
  assert.match(ctx.archiveSummary([{ size: 10 }, { size: 20 }]), /2 份 · 30 B/)
})
