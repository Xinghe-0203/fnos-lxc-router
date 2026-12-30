// Run from the repository root with playwright-core and Chromium available.
// All HTTP traffic is intercepted. No host, gateway or container is contacted.
const { chromium } = require('playwright-core')
const assert = require('node:assert/strict')

async function test() {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM || '/usr/bin/chromium'})
  try {
    const page = await browser.newPage({viewport:{width:1320,height:930}})
    const errors = [], writes = []
    page.setDefaultTimeout(10000)
    page.on('pageerror', error => errors.push(error.message))
    const id = 'router-123456abcd'
    const row = { config: { id, name:'iStoreOS', bridge:'lan0', mac:'02:11:22:33:44:55',
      imageId:'istoreos-x86-64', addressMode:'static', address:'192.168.1.8/24', gateway:'192.168.1.1',
      dns:['192.168.1.1'], memoryMiB:512, vcpus:1 }, revision:'a'.repeat(64),
      state:'running', openClash:'absent', connected:true, addresses:['192.168.1.8'] }
    const data = {
      status:{runtime:'lxc', demo:false, live:false, observedAt:new Date().toISOString(),
        report:{arch:'amd64',ready:true,checks:[],bridgeLinks:[{bridge:'lan0',status:'up',carrier:'on'}]}},
      bridges:['lan0'], 'ovs/bridges':[],
      dependencies:[{id:'openclash-apk', name:'OpenClash', version:'0.48.002', format:'apk',cached:true,kind:'package'}],
      instances:{runtime:'lxc',instanceControl:'local',instances:[row]},
      'lxc/archives?kind=exports&page=1':{items:[],total:0,bytes:0,page:1,pages:1}
    }
    const files = Array.from({length:21},(_,i)=>({
      name:id+'-'+(1797510000000-i)+'.tar.gz',version:i.toString(16).padStart(64,'0'),
      container:id,created:1797510000000-i,size:1024
    }))
    const digest = a => a.version.split('').reverse().join('')
    const filtered = []
    let tunOnline = false
    let dnsOnline = true
    let conflict = true, late, latest, loseReply = false
    let releaseDigest
    const oldDigest = new Promise(resolve => { releaseDigest = resolve })
    data.status.archiveJobs=[]
    await page.route('**/*', async route => {
      const req = route.request()
      const url = req.url().split('/app/fnos-router/')[1]
      if (url == null) return route.abort()
      if (!url.startsWith('api/v1/')) return route.fulfill({
        path:'internal/panel/static/'+(url || 'index.html'),
        headers:{'Content-Security-Policy':"default-src 'self'; base-uri 'none'; object-src 'none'"}
      })
      const path = url.slice(7)
      if (req.method()==='GET') {
        if (path.startsWith('lxc/archives?kind=snapshots&')) {
          const params = new URL(req.url()).searchParams
          const p = Number(params.get('page'))
          if (params.has('container')) filtered.push(params.get('container'))
          return route.fulfill({json:{page:p,pages:2,items:files.slice((p-1)*20,p*20),total:21,bytes:21504}})
        }
        if (path.startsWith('lxc/archives/snapshots/')) {
          const a = files.find(f=>path.endsWith('/'+f.name+'/digest?version='+f.version))
          if (!a) { errors.push(path);return route.abort() }
          if (a === files[0]) {
            await oldDigest
            late = true
          }
          if (a === files[2]) return route.fulfill({json:{...a,version:files[3].version,sha256:digest(a)}})
          return route.fulfill({json:{...a,sha256:digest(a)}})
        }
        if (path.startsWith('jobs/')) {
          const task = data.status.archiveJobs.find(j=>path==='jobs/'+j.id)
          if (!task) { errors.push(path);return route.abort() }
          return route.fulfill({json:task})
        }
        return route.fulfill({json:data[path] || {}})
      }
      const body = req.postDataJSON()
      if (path==='instances/'+id+'/diagnose') {
        return route.fulfill({json:{state:'running',pid:2108,bridge:'lan0',veth:'fr123456abcd',vethState:'up',hostToGuest:'ok',guestToGateway:'ok',
          addresses:['172.17.0.1','192.168.1.8'],lanIPv4:'192.168.1.8',gateway:'192.168.1.1',ovsPort:3,ovsLink:'up',
          problems:tunOnline?[]:['容器缺少 /dev/net/tun，请核对设备。'],
          guest:{openClash:tunOnline?'running':'disabled',mode:'tun',forwarding:true,defaultRoute:true,
            redirects:false,dnsListening:dnsOnline,tunInterface:tunOnline,tunRoute:tunOnline,tunDevice:tunOnline}}})
      }
      const op = req.headers()['x-fnos-operation']
      writes.push({path,body,op})
      if (path==='instances/'+id+'/start') {
        row.state='running'
        return route.fulfill({json:{ok:true,state:'running',networkReady:false}})
      }
      if (['export','snapshot','restore'].some(action=>path==='instances/'+id+'/'+action)) {
        const action = path.split('/').pop()
        if (loseReply) {
          loseReply = false
          return route.abort('failed')
        }
        latest = {id:'task'+writes.length,target:id,status:'running',kind:'lxc-'+action,started:Date.now()}
        data.status.archiveJobs.push(latest)
        return route.fulfill({status:202,json:latest})
      }
      if (path==='instances/'+id+'/install') {
        row.openClash='installed'
        row.openClashCore='missing'
        row.openClashSetting='disabled'
        return route.fulfill({json:{installed:true,manager:'apk'}})
      }
      if (path==='instances/'+id+'/stop') {
        await new Promise(resolve=>setTimeout(resolve,1200))
        row.state='stopped'
        row.connected=false
        row.addresses=[]
        return route.fulfill({json:{ok:true,state:'stopped'}})
      }
      if (path==='instances/'+id+'/configure') {
        if (conflict) {
          conflict = false
          return route.fulfill({status:409,json:{error:'地址已被占用'}})
        }
        row.config={...row.config,...body}
        row.limitsConfigured=true
        row.revision='b'.repeat(64)
        return route.fulfill({json:{ok:true,state:'stopped'}})
      }
      errors.push(path)
      return route.abort()
    })
    const click = name => page.getByRole('button',{name,exact:true}).click()
    await page.goto('http://localhost/app/fnos-router/')
    await click('显示设置')
    await page.locator('#appearance [value=dark]').check()
    await click('完成')
    assert.equal(await page.locator('html').getAttribute('data-theme'),'dark')
    await click('实例与网络')
    assert.equal(await page.getByText('编辑配置').count(),0)
    await click('安装 OpenClash')
    await click('开始安装')
    await page.waitForSelector('.installed:disabled')
    await page.getByText(/缺少 Meta 内核/).waitFor()
    assert.match(await page.locator('.core-status').innerText(), /配置未启用/)
    row.openClashCore='present'
    row.openClashSetting='enabled'
    await page.reload()
    await click('实例与网络')
    await page.waitForSelector('.installed:disabled')
    await page.getByText(/已检测到 Meta 内核文件/).waitFor()
    assert.match(await page.locator('.core-status').innerText(), /配置已启用/)
    await page.setViewportSize({width:390,height:780})
    await click('网络诊断')
    await page.waitForSelector('#modal[open]')
    assert(await page.locator('#modal').evaluate(el=>el.scrollWidth<=el.clientWidth+1))
    const diag=page.locator('#modalBody')
    assert.match(await diag.innerText(), /缺少 \/dev\/net\/tun/)
    assert.match(await diag.innerText(), /配置已关闭/)
    assert(!/记下原设置/.test(await diag.innerText()))
    await page.locator('#close').click()
    await page.setViewportSize({width:1320,height:930})
    tunOnline=true
    await click('网络诊断')
    await page.waitForSelector('#modal[open]')
    const healthy=await diag.innerText()
    assert.match(healthy, /内核进程运行中/)
    assert.match(healthy, /局域网 IPv4\s*192\.168\.1\.8/)
    assert.match(healthy, /其他地址\s*172\.17\.0\.1/)
    assert.match(healthy, /网关和 DNS 都改为 192\.168\.1\.8/)
    assert.doesNotMatch(healthy, /改为 172\.17|缺少 \/dev/)
    await page.locator('#close').click()
    const savedRow = {...row}
    row.config={...row.config,addressMode:'dhcp',address:'',gateway:'',dns:[]}
    row.addresses=['172.17.0.1','192.168.1.8']
    row.lanIPv4='192.168.1.8'
    row.gateway='192.168.1.1'
    await page.reload()
    await click('实例与网络')
    const card=page.locator('#instances .instance-card').first()
    assert.match(await card.innerText(),/实际 IPv4\s*192\.168\.1\.8/)
    assert.match(await card.innerText(),/上游网关\s*192\.168\.1\.1/)
    assert.match(await card.innerText(),/其他 IPv4\s*172\.17\.0\.1/)
    await click('网络诊断')
    await page.waitForSelector('#modal[open]')
    assert.match(await diag.innerText(),/局域网 IPv4\s*192\.168\.1\.8/)
    assert.doesNotMatch(await diag.innerText(),/改为 172\.17/)
    await page.locator('#close').click()
    delete row.lanIPv4
    row.addresses=['172.17.0.1']
    await page.reload()
    await click('实例与网络')
    assert.match(await card.innerText(),/实际 IPv4\s*未获取/)
    assert.doesNotMatch(await card.innerText(),/实际 IPv4\s*172\.17/)
    delete row.gateway
    Object.assign(row,savedRow)
    await page.reload()
    await click('实例与网络')
    dnsOnline=false
    await click('网络诊断')
    await page.waitForSelector('#modal[open]')
    assert.match(await diag.innerText(), /未检测到监听/)
    assert.doesNotMatch(await diag.innerText(), /网关和 DNS 都改为/)
    await page.locator('#close').click()
    await click('停止')
    await page.waitForSelector('.inline-progress')
    assert(await page.getByRole('button',{name:'停止',exact:true}).isDisabled())
    await page.getByText(/容器关机期间服务不可用/).waitFor()
    await click('编辑配置')
    assert.equal(await page.locator('#settings [name=address]').inputValue(),'192.168.1.8/24')
    await page.locator('#settings [name=memoryMiB]').fill('1024')
    await page.locator('#settings [name=vcpus]').fill('2')
    await page.locator('#settings [name=address]').fill('192.168.1.9/24')
    await click('保存配置')
    await page.waitForSelector('#settings .error')
    await page.locator('#settings [name=address]').fill('192.168.1.10/24')
    for(const width of [320,390,1320]){
      await page.setViewportSize({width,height:width<400?650:850})
      if (width<400) {
        const dns=page.locator('#settings input[name=dns]')
        await dns.scrollIntoViewIfNeeded()
        assert(await dns.evaluate(input=>{
          const dialog=input.closest('dialog')
          const body=dialog.querySelector('.settings-body')
          const submit=dialog.querySelector('button[type=submit]').getBoundingClientRect()
          const header=dialog.querySelector('.dialog-header').getBoundingClientRect()
          const bounds=input.getBoundingClientRect()
          const field=body.getBoundingClientRect()
          return field.bottom<=submit.top && bounds.bottom<=submit.top && bounds.top>=header.bottom &&
            submit.bottom<=innerHeight && dialog.scrollHeight<=dialog.clientHeight+1 &&
            document.elementFromPoint(bounds.x+8,bounds.y+bounds.height/2)===input
        }), 'DNS must be reachable without the save button covering it')
      }
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth &&
        document.querySelector('#settings').scrollWidth<=document.querySelector('#settings').clientWidth))
    }
    await click('保存配置')
    await page.waitForSelector('#settings:not([open])',{state:'attached'})
    await page.getByText('1024 MiB',{exact:true}).waitFor()
    assert.equal(writes[3].body.address,'192.168.1.10/24')
    assert.equal(writes[3].body.vcpus,2)
    assert.equal(writes[3].body.mac,undefined)
    await click('编辑配置')
    await page.locator('#settings [name=addressMode]').selectOption('dhcp')
    await click('保存配置')
    await page.waitForSelector('#settings:not([open])',{state:'attached'})
    assert.equal(writes.length,5)
    for(const key of ['address','gateway','dns']) assert(!Object.hasOwn(writes[4].body,key))
    await click('操作记录')
    assert.match(await page.locator('#activity').innerText(),/配置已保存/)
    assert.match(await page.locator('#activity').innerText(),/地址已被占用/)
    console.log('PASS Vue · TUN diagnostics, client gateway, plugin status, stop feedback, failed edit, static + DHCP, history and layout')

    row.limitsConfigured=false
    await page.reload()
    await click('实例与网络')
    await click('写入资源配额')
    await click('确认写入')
    await page.getByText(/配额已写入并回读核对/).first().waitFor()
    assert.equal(writes.at(-1).body.applyLimits,true)
    assert.equal(writes.at(-1).body.vcpus,2)
    await page.locator('#settings:not([open])').waitFor({state:'attached'})
    await click('迁移')
    const list=page.locator('[data-archive-kind=snapshots]')
    await list.getByRole('button',{name:'下一页'}).click()
    await list.getByText('第 2 / 2 页').waitFor()
    await list.getByRole('button',{name:'查看 SHA-256'}).click()
    await list.getByText(digest(files[20])).waitFor()
    await click('实例与网络')
    await click('恢复快照')
    const select=page.locator('#settings select[name=snapshot]')
    const submit=page.getByRole('button',{name:'恢复并覆盖当前容器'})
    await select.waitFor()
    assert(await submit.isDisabled())
    await select.selectOption(files[2].name)
    await page.locator('#settings .error').waitFor()
    assert(await submit.isDisabled())
    await select.selectOption(files[0].name)
    await page.locator('#settings .inline-progress').waitFor()
    assert(await submit.isDisabled())
    await select.selectOption(files[1].name)
    await page.locator('#settings code').getByText(digest(files[1])).waitFor()
    releaseDigest()
    await page.locator('#settings').getByRole('button',{name:'下一页'}).click()
    await page.locator('#settings').getByText(/第 2 \/ 2 页/).waitFor()
    assert(await submit.isDisabled())
    await select.selectOption(files[20].name)
    await page.locator('#settings code').getByText(digest(files[20])).waitFor()
    assert(late)
    assert.deepEqual(filtered,[id,id])
    for(const width of [390,1320]){
      await page.setViewportSize({width,height:850})
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth &&
        document.querySelector('#settings').scrollWidth<=document.querySelector('#settings').clientWidth))
    }
    await submit.click()
    await page.locator('#settings:not([open])').waitFor({state:'attached'})
    await page.locator('.inline-progress').filter({hasText:'备份当前容器'}).waitFor()
    assert.deepEqual(writes.at(-1).body,{snapshot:files[20].name,sha256:digest(files[20])})
    assert.match(writes.at(-1).op,/^[0-9a-f]{32}$/)
    await page.reload()
    await click('实例与网络')
    await page.locator('.inline-progress').filter({hasText:'备份当前容器'}).waitFor()
    assert(await page.getByRole('button',{name:'启动',exact:true}).isDisabled())
    latest.status='done'
    latest.archive={...files[3],sha256:digest(files[3])}
    await page.locator('#jobs').getByText('恢复前快照 '+files[3].name,{exact:false}).waitFor({state:'attached'})
    loseReply=true
    await click('导出备份')
    await page.getByText(/连接中断，操作结果未确认/).first().waitFor()
    const lost=writes.at(-1)
    await click('导出备份')
    await page.locator('.inline-progress').filter({hasText:'校验归档'}).waitFor()
    assert.equal(writes.at(-1).op,lost.op)
    assert.match(lost.op,/^[0-9a-f]{32}$/)
    latest.status='unconfirmed'
    latest.error='服务连接已断开'
    await page.locator('#jobs').getByText(/结果待核实.*服务连接已断开/).waitFor({state:'attached'})
    await click('创建快照')
    await page.locator('.inline-progress').filter({hasText:'校验归档'}).waitFor()
    latest.status='failed'
    latest.error='磁盘空间不足'
    await page.locator('#jobs').getByText(/任务失败.*磁盘空间不足/).waitFor({state:'attached'})
    assert.equal(new Set(writes.slice(-4).map(w=>w.op)).size,3)
    assert.equal(writes.filter(w=>w.path.endsWith('/restore')).length,1)
    await click('启动')
    await page.getByText(/网络就绪状态未确认/).first().waitFor()
    assert.equal(await page.getByText(/已启动，网络已就绪/).count(),0)
    assert.deepEqual(errors,[])
    console.log('PASS Vue · limits, archive pages, stale digest, restore, task reload, failures and network readiness')
  } finally { await browser.close() }
}
test().catch(err=>{console.error(err);process.exitCode=1})
