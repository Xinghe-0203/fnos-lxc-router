'use strict'

// Render only the observations supplied by the manager. In particular, a
// local link indication or an empty ARP cache is never a connectivity test.
function networkView(node) {
  function signal(link = {}) {
    const up = link.status === 'up', down = link.status === 'down'
    const name = up ? '宿主接口已启用' : down ? '链路不可用' : '链路待核实'
    const state = node('span', name, 'badge ' + (up ? 'info' : down ? 'bad' : 'wait'))
    const carrier = link.carrier === 'on' ? '有载波' : link.carrier === 'off' ? '无载波' : '载波未知'
    const mtu = Number.isInteger(link.mtu) && link.mtu > 0 ? link.mtu : '未上报'
    const parts = [link.operState || 'unknown', carrier, 'MTU ' + mtu]
    if (link.mac) parts.push('MAC ' + link.mac)
    if (Array.isArray(link.addresses) && link.addresses.length) parts.push('地址 ' + link.addresses.join('、'))
    return { state, detail: parts.join(' · ') }
  }

  function links(container, observations, demo, bridges) {
    const list = container.querySelector('.link-list')
    container.hidden = !observations.length
    if (!list.childElementCount) container.open = observations.length <= 4
    container.querySelector('summary').textContent =
      (demo ? '模拟网桥信号' : '宿主网桥与 OVS 端口') + ' · ' + observations.length
    const byName = new Map((bridges || []).map((b) => [b.name, b]))
    list.replaceChildren(...observations.map((link) => {
      const info = byName.get(link.bridge)
      // Prefer the freshly read sysfs/ovsdb values when the detail call
      // succeeded; the preflight sample is only a fallback.
      const merged = info
        ? {
            ...link,
            operState: info.operState || link.operState,
            carrier: info.carrier === '1' ? 'on' : info.carrier === '0' ? 'off' : link.carrier,
            mtu: Number.isInteger(info.mtu) && info.mtu > 0 ? info.mtu : link.mtu,
            mac: info.mac || link.mac,
            addresses: Array.isArray(info.addresses) ? info.addresses : link.addresses
          }
        : link
      const box = node('div', null, 'link-card')
      const headline = node('div', null, 'row')
      const { state, detail } = signal(merged)
      headline.append(node('strong', link.bridge), state)
      box.append(headline, node('div', detail, 'caption'))
      const ports = Array.isArray(info?.ports) ? info.ports : []
      if (ports.length) {
        const ul = node('ul', null, 'port-list')
        for (const port of ports) {
          const bits = [port.name, 'ofport ' + port.ofport, '链路 ' + (port.link || '未知')]
          if (port.type) bits.push(port.type)
          if (port.mac) bits.push(port.mac)
          ul.append(node('li', bits.join(' · '), 'caption'))
        }
        box.append(ul)
      }
      return box
    }))
  }

  function facts(rows) {
    const dl = node('dl', null, 'facts')
    for (const [name, value] of rows) dl.append(node('dt', name), node('dd', value))
    return dl
  }

  function comparison(net, gateway) {
    const table = node('table', null, 'comparison')
    const head = table.createTHead().insertRow()
    for (const text of ['比对范围', 'IPv4', 'MAC']) {
      const th = node('th', text)
      th.scope = 'col'
      head.append(th)
    }
    const body = table.createTBody()
    for (const [label, ip, mac] of [
      ['本机接口', net.hostIP, net.hostMAC],
      ['网关与本机', gateway, 'not_applicable'],
      ['桥上 ARP', net.arpIP, net.arpMAC]
    ]) {
      const row = body.insertRow()
      const th = node('th', label)
      th.scope = 'row'
      row.append(th)
      for (const result of [ip, mac]) {
        const cell = row.insertCell()
        if (result === 'conflict') cell.append(node('strong', '有冲突', 'bad'))
        else if (result === 'not_seen') cell.textContent = '未见匹配'
        else if (result === 'not_applicable') cell.textContent = '不适用'
        else cell.append(node('span', '待核实', 'wait'))
      }
    }
    return table
  }

  function preview(saved) {
    const { plan, name, addressMode, address, recorded, demo } = saved
    const net = plan.network
    const header = node('div', null, 'row')
    header.append(node('strong', name), node('span', (demo ? '模拟 · ' : '') + '预览于 ' + recorded, 'tag'))
    const rows = [
      ['目标网桥', plan.bridge],
      ['计划 IP', addressMode === 'dhcp' ? '上游 DHCP（未获取）' : address],
      ['rootfs', saved.imageName ? saved.imageName + '（未校验）' : '未选择，仅预览网络']
    ]
    if (net?.mac) rows.push(['候选 MAC', net.mac])
    const content = [header, facts(rows)]
    if (net) {
      const verdict = node('div', null, 'row')
      // Older plans may say review without the upstream gateway comparison.
      // Keep a reported conflict, but never infer a match state from the verdict.
      const gatewayKnown = net.addressMode === addressMode && (
        (addressMode === 'static' && net.hostGateway === 'not_seen') ||
        (addressMode === 'dhcp' && net.hostGateway === 'not_applicable')
      )
      const gateway = gatewayKnown || net.hostGateway === 'conflict' ? net.hostGateway : 'unknown'
      const review = net.verdict === 'review' && gatewayKnown
      verdict.append(
        node('h3', '本地比对'),
        node('span', review ? '仍需人工复核' : '保持断网', 'badge ' + (review ? 'wait' : 'bad'))
      )
      content.push(verdict)
      if (net.link) {
        const { state, detail } = signal(net.link)
        const link = node('div', null, 'row preview-link')
        link.append(state, node('span', detail, 'caption'))
        content.push(link)
      }
      content.push(comparison(net, gateway))
      content.push(node('p', net.scope || '未见匹配不代表地址可用。请先核对主路由和离线设备。', 'caption'))
    }
    function instructions(label, values, warning = false) {
      if (!Array.isArray(values) || !values.length) return
      const panel = node('details', null, 'instructions')
      const list = node(warning ? 'ul' : 'ol')
      for (const msg of values) list.append(node('li', msg))
      panel.append(node('summary', label), list)
      panel.open = warning || !net
      content.push(panel)
    }
    const warnings = Array.isArray(plan.warnings) ? plan.warnings.filter((w) => w !== net?.scope) : []
    instructions('注意事项', warnings, true)
    instructions('计划步骤', plan.steps)
    instructions('回退预案', plan.rollback)
    if (plan.uidMap || plan.gidMap) {
      const mapping = node('details', null, 'instructions')
      mapping.append(node('summary', '候选 ID 映射（未分配）'), facts([
        ['UID', plan.uidMap || '未核实'], ['GID', plan.gidMap || '未核实']
      ]))
      content.push(mapping)
    }
    return content
  }

  return { links, preview }
}
