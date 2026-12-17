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
    assert.equal($('#bridge-count').textContent, '待刷新')
    assert.doesNotMatch(list.textContent, /宿主接口已启用|有载波|1500/)
    assert.match(list.textContent, /链路待核实/)
    assert.match(choice.textContent, /链路待核实/)
    assert.equal(choice.value, 'lan')
    assert.doesNotMatch($('#move-host').textContent, /个可见|项通过/)
    assert.match($('#move-host').textContent, /待刷新/)
    refresh()
    assert.equal(choice.value, 'lan')
    assert.doesNotMatch(choice.textContent, /待核实/)
  }
  return { ctx, $, checkExpired }
}

test('failed refresh discards live OVS evidence but preserves the selected bridge', () => {
  const { ctx, checkExpired } = fixture()
  ctx.snapshot.stale = true
  ctx.markOutdated()
  ctx.markOutdated()
  checkExpired()
})

test('a pending refresh does not extend the lifetime of the previous link reading', () => {
  const { ctx, $, checkExpired } = fixture()
  ctx.age = 119000
  $('#refresh').disabled = true
  ctx.scheduleDashboard()
  assert.equal(ctx.dashboardTimer?.ms, 1000)
  ctx.age = 120000
  ctx.dashboardTimer.cb()
  checkExpired()
})

test('idle expiry at two minutes removes old positive link labels without polling', () => {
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
