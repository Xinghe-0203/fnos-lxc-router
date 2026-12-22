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
      'lxc/archives?kind=exports':[], 'lxc/archives?kind=snapshots':[]
    }
    let conflict = true
    await page.route('**/*', async route => {
      const req = route.request()
      const url = req.url().split('/app/fnos-router/')[1]
      if (url == null) return route.abort()
      if (!url.startsWith('api/v1/')) return route.fulfill({
        path:'internal/panel/static/'+(url || 'index.html'),
        headers:{'Content-Security-Policy':"default-src 'self'; base-uri 'none'; object-src 'none'"}
      })
      const path = url.slice(7)
      if (req.method()==='GET') return route.fulfill({json:data[path] || {}})
      const body = req.postDataJSON()
      writes.push({path,body})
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
    for(const width of [390,1320]){
      await page.setViewportSize({width,height:850})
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
    assert.deepEqual(errors,[])
    console.log('PASS Vue · plugin status, stop feedback, failed edit, static + DHCP, history and layout')
  } finally { await browser.close() }
}
test().catch(err=>{console.error(err);process.exitCode=1})
