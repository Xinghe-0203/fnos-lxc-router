// Real panel callbacks with local test data only. No listeners or guest.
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
function fixture(format = 'ipk') {
  const apk = format === 'apk'
  const plugin = {
    id: 'openclash-' + format, kind: 'package', format, arch: apk ? 'noarch' : 'all',
    version: '0.48.002', sha256: 'b'.repeat(64), size: 1024, cached: true
  }
  const root = {
    id: 'local-rootfs-x86-64', kind: 'rootfs', arch: 'x86_64', format: 'tar.gz',
    sha256: 'a'.repeat(64), size: 1234, cached: true, inventoryPlugin: plugin.id
  }
  const report = () => ({
    scope: 'offline-inventory-only', guestRelease: 'iStoreOS ' + (apk ? '25.12.6-2026112721' : '24.10.8-2026073111'),
    rootfsSHA256: root.sha256, guestArch: root.arch, packageManager: apk ? 'apk' : 'opkg',
    packageRecords: apk ? 1065 : 1041, openClashRecord: false, mihomoRecord: false,
    missingDeclared: ['ruby', 'ruby-yaml'], missingFirewall4: ['ruby', 'ruby-yaml'],
    kernelPackageRecords: ['kmod-inet-diag', 'kmod-nft-tproxy', 'kmod-tun'],
    verifiedArtifact: {
      name: 'luci-app-openclash', version: plugin.version, format, arch: plugin.arch, sha256: plugin.sha256,
      depends: ['bash', 'ca-bundle', 'curl', 'dnsmasq-full', 'ip-full', 'kmod-tun', 'libc',
        ...(apk ? ['luci-compat'] : []), 'ruby', 'ruby-yaml', 'unzip']
    },
    notChecked: ['publisher-signature', 'dependency-closure', 'installed-files', 'host-kernel-capabilities', 'mihomo-core', 'service-state', 'network'],
    guestAPKCheck: apk ? {
      keyCount: 3, signerKeyID: '6106a7dc78ca3a7f9de126f4b12ecc77', status: 'no-matching-guest-key'
    } : undefined
  })
  const controls = [], outputs = [], calls = []
  const ctx = {
    key: 'test', session: 1, jobs: new Map(), snapshot: { files: new Map([[root.id, root], [plugin.id, plugin]]) },
    info: { demo: false }, minute: 60000, snapshotAge: () => 0, isLxc: () => true, transfers: {},
    setTimeout, clearTimeout, AbortController, notice() {},
    $$: (s) => s.endsWith('[data-inventory]') ? controls : s.endsWith('[data-inventory-output]') ? outputs : [],
    node: (tag, text) => ({ tag, text, dataset: {}, children: [], setAttribute() {},
      replaceChildren(...els) { this.children = els } }),
    button: (text, click) => { const b = { dataset: {}, text, click }; controls.push(b); return b },
    item: (title, caption) => ({ title, caption, querySelector: () => ({ append: out => outputs.push(out) }) }),
    api: (url, opts) => new Promise((resolve, reject) => calls.push({ url, opts, resolve, reject }))
  }
  vm.runInNewContext(source, ctx)
  const rendered = () => outputs.map((o) => o.children.map((c) => c.text).join(' ')).join('')
  return { ctx, root, plugin, report, controls, calls, rendered }
}

test('a catalog is only a hint: unrecognized roots or missing/wrong plugins have no action', () => {
  const { ctx, root, plugin, controls, calls } = fixture()
  root.cached = false
  assert.match(ctx.inventoryRow().caption, /派生根盘/)
  root.cached = true
  delete root.inventoryPlugin
  assert.match(ctx.inventoryRow().caption, /不在/)
  root.inventoryPlugin = plugin.id
  plugin.cached = false
  assert.match(ctx.inventoryRow().caption, /24 版 · IPK/)
  plugin.cached = true
  plugin.arch = 'noarch'
  ctx.inventoryRow()
  assert.equal(controls.length, 0)
  assert.equal(calls.length, 0)
})
for (const format of ['ipk', 'apk']) {
  test(format + ': one explicit bodyless request, no download or installation, expires with catalog', async () => {
    const { ctx, controls, calls, report, rendered } = fixture(format)
    ctx.inventoryRow()
    assert.equal(controls.length, 1)
    assert.equal(calls.length, 0)
    const wait = controls[0].click()
    assert.equal(controls[0].disabled, true)
    await assert.rejects(controls[0].click())
    assert.equal(calls.length, 1)
    assert.equal(calls[0].url, 'dependency-sets/openclash/inventory')
    assert.equal(calls[0].opts.method, 'POST')
    assert.deepEqual(Object.keys(calls[0].opts).sort(), ['method', 'signal'])
    calls[0].resolve(report())
    await wait
    assert.equal(controls[0].disabled, false)
    assert.match(rendered(), /ruby、ruby-yaml.*Firewall4.*ruby、ruby-yaml.*OpenClash：未见记录.*Mihomo：未见记录.*未验证发布者/)
    assert.match(rendered(), format === 'apk' ? /1065.*3 把公钥均不匹配/ : /1041.*24 版 Ruby/)
    ctx.snapshot.outdated = true
    ctx.updateDownloadButtons()
    assert.equal(rendered(), '')
    assert.equal(controls[0].disabled, true)
    await assert.rejects(controls[0].click())
    assert.equal(calls.length, 1)
  })
}
test('clear pending on import/refresh; discard late responses, revoked sessions, or mismatched files', async () => {
  for (const action of ['clear', 'session', 'snapshot', 'slot', 'expiry', 'digest', 'error']) {
    const { ctx, controls, calls, report, plugin, rendered } = fixture()
    ctx.inventoryRow()
    const wait = controls[0].click()
    const value = report()
    switch (action) {
      case 'clear': ctx.clearInventory(); assert.equal(calls[0].opts.signal.aborted, true); break
      case 'session': ctx.session++; break
      case 'snapshot': ctx.snapshot = { ...ctx.snapshot }; break
      case 'slot': ctx.snapshot.files.set(plugin.id, { ...plugin }); break
      case 'expiry': ctx.snapshotAge = () => 120000; break
      case 'digest': plugin.sha256 = '0'.repeat(64); break
    }
    if (action === 'error') calls[0].reject(new Error('read failed'))
    else calls[0].resolve(value)
    if (['clear', 'session', 'snapshot'].includes(action)) await wait
    else await assert.rejects(wait)
    assert.equal(rendered(), '')
  }
})
test('reject switched, malformed, or overclaiming reports', () => {
  const { ctx, root, plugin, report } = fixture('apk')
  for (const change of [
    r => { r.rootfsSHA256 = plugin.sha256 }, r => { r.verifiedArtifact.sha256 = root.sha256 },
    r => { r.scope = 'ready' }, r => { r.packageManager = 'opkg' }, r => { r.guestAPKCheck.status = 'trusted' },
    r => { r.missingDeclared.push('elsewhere') }, r => { r.notChecked = [] }, r => { r.mihomoRecord = 'running' },
    r => { delete r.kernelPackageRecords }, r => { r.kernelPackageRecords.push('extra') },
    r => { r.kernelPackageRecords.pop() }, r => { r.missingFirewall4.push('kmod-tun') },
    r => { r.missingDeclared.push('kmod-tun') }, r => { r.verifiedArtifact.depends[5] = 'other' },
    r => { r.notChecked = r.notChecked.filter((x) => x !== 'host-kernel-capabilities') },
    r => { delete r.verifiedArtifact }, r => { r.missingFirewall4.push('bad name') }
  ]) {
    const value = report()
    change(value)
    assert.throws(() => ctx.inventoryText(value, root, plugin), /结果不一致/)
  }
})

function withHost() {
  const f = fixture()
  const checks = ['tun', 'nft_tproxy', 'inet_diag', 'tcp_diag', 'udp_diag', 'raw_diag']
    .map((id) => ({ id, ok: true, status: 'available', ...(id.endsWith('_diag') ? { optional: true } : {}) }))
  const observedAt = '2026-12-16T12:01:02Z'
  f.ctx.info = { runtime: 'lxc', live: false, demo: false, observedAt, report: { arch: 'amd64', checks } }
  f.ctx.snapshot.sampled = { server: Date.parse(observedAt) }
  return { ...f, checks }
}

test('compare bounded records against one host snapshot without asserting guest access', async () => {
  const { ctx, controls, calls, checks, report, rendered } = withHost()
  Object.assign(checks[0], { ok: false, status: 'missing' })
  Object.assign(checks[3], { ok: false, status: 'missing' })
  Object.assign(checks[4], { ok: false, status: 'unknown' })
  ctx.inventoryRow()
  const wait = controls[0].click()
  const value = report()
  value.kernelPackageRecords.splice(1, 1)
  value.missingFirewall4.push('kmod-nft-tproxy')
  calls[0].resolve(value)
  await wait
  assert.equal(calls.length, 1)
  assert.match(rendered(), /不证明容器能使用/)
  assert.match(rendered(), /kmod-tun：根盘有记录 · 宿主 TUN 未发现有效节点/)
  assert.match(rendered(), /kmod-nft-tproxy：根盘缺记录 · 宿主 nft_tproxy 有启用证据/)
  assert.match(rendered(), /INET 有启用证据、TCP 配置明确禁用、UDP 待核实、RAW 有启用证据/)
  ctx.snapshot.outdated = true
  ctx.updateDownloadButtons()
  assert.equal(rendered(), '')
})

test('unobserved, inconsistent or expired evidence cannot become positive or unsupported', () => {
  for (const change of [
    ({ ctx }) => { ctx.info.demo = true }, ({ ctx }) => { ctx.info.runtime = 'kvm' },
    ({ ctx }) => { ctx.info.report.arch = 'arm64' }, ({ ctx }) => { ctx.snapshot.sampled.server++ },
    ({ ctx }) => { ctx.snapshotAge = () => 120000 }, ({ ctx }) => { ctx.snapshot.stale = true },
    ({ checks }) => { checks.push({ id: 'probe' }) }, ({ checks }) => { checks.splice(0) },
    ({ checks }) => { checks.push(...checks) }, ({ checks }) => { checks.forEach(c => { c.ok = false }) },
    ({ checks }) => { checks.forEach(c => { c.optional = !c.optional }) }
  ]) {
    const f = withHost()
    change(f)
    const text = f.ctx.inventoryText(f.report(), f.root, f.plugin).join(' ')
    assert.equal(text.match(/待核实/g).length, 6)
    assert.doesNotMatch(text, /节点可见|有启用证据|配置明确禁用|未发现有效节点/)
  }
  const { ctx, report, root, plugin } = withHost()
  assert.match(ctx.inventoryText(report(), root, plugin).join(' '), /宿主 TUN 节点可见，未打开/)
})
