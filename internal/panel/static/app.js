'use strict'
const $ = (s) => document.querySelector(s)
const $$ = (s) => [...document.querySelectorAll(s)]
let key = ''
let info = {}
let bridges = []
let entries = []
const jobs = new Map()
const stateLabel = { running:'运行中',stopped:'已关机',stopping:'关机中',unknown:'未确认',paused:'暂停',saved:'已保存状态' }
function node(tag, text, className) {
  const el = document.createElement(tag)
  if (text != null) el.textContent = text
  if (className) el.className = className
  return el
}
function notice(message, bad=false) {
  const el=$('#notice')
  el.textContent=message
  el.hidden=!message
  el.classList.toggle('error',bad)
}
function button(text, listener, style='quiet') {
  const el=node('button',text,style);el.type='button'
  el.addEventListener('click',()=>Promise.resolve(listener()).catch(e=>notice(e.message,true)))
  return el
}
function item(title, detail, actions=[]) {
  const root=node('div',null,'item'), copy=node('div')
  copy.append(node('strong',title),node('div',detail,'caption'))
  const group=node('div',null,'actions')
  group.append(...actions);root.append(copy,group)
  return root
}
function go(section) {
  if(!key) return
  $$('[data-section]').forEach(el=>{el.hidden=el.dataset.section!==section})
  $$('.top [data-target]').forEach(el=>{
    if(el.dataset.target===section)el.setAttribute('aria-current','page')
    else el.removeAttribute('aria-current')
  })
}
function apiURL(path) { return new URL('api/v1/'+path, document.baseURI) }
async function fetchAuth(path, options={}) {
  const h=new Headers(options.headers||{})
  h.set('Authorization','Bearer '+key)
  const response=await fetch(apiURL(path),{...options,headers:h,credentials:'same-origin',cache:'no-store'})
  if (!response.ok) {
    let reason='请求未完成（'+response.status+'）'
    try {reason=(await response.json()).error||reason}catch{}
    throw new Error(reason)
  }
  return response
}
async function api(path, options={}) {return (await fetchAuth(path,options)).json()}
function post(path,value={}) {
  return api(path,{method:'POST',body:JSON.stringify(value),headers:{'Content-Type':'application/json'}})
}
function onForm(selector, handler) {
  $(selector).addEventListener('submit',async e=>{
    e.preventDefault()
    const form=e.currentTarget, submit=form.querySelector('button[type=submit]')
    if(submit.disabled)return
    submit.disabled=true;notice('')
    try{await handler(new FormData(form))}catch(err){notice(err.message,true)}
    finally{submit.disabled=false}
  })
}
function setChoices(el,values,label='请选择') {
  const previous=el.value
  el.replaceChildren(new Option(label,''))
  values.forEach(([v,t])=>el.add(new Option(t,v)))
  if(values.some(([v])=>v===previous))el.value=previous
}
function isLxc(){return info.runtime==='lxc'}
function active(){return info.demo||info.live}
function renderStatus() {
  $('#mode').textContent=info.demo?'模拟演示':info.live?'已开放实机控制':'只读预览'
  $('#checks').replaceChildren(...(info.report?.checks||[]).map(c=>item(c.id,c.detail,[node('span',c.ok?'可用':c.status==='unknown'?'待确认':'未通过','badge')])))
  const form=$('#create')
  $('#runtime-note').textContent=isLxc()
    ? '当前 LXC 仅生成计划，不执行接入或更改飞牛网络。'
    : '试接后 75 秒未确认将尝试撤回，仅管理本实例的虚拟网卡。'
  $('#migration-note').textContent=isLxc()
    ? 'LXC 迁移执行暂未开放；不会导入或启动真实容器。'
    : '导入到新实例，不覆盖旧磁盘，不自动启动或接入网桥。'
  setChoices($('#artifactImport [name=kind]'),isLxc()
    ? [['local-rootfs-x86-64','x86-64 rootfs .tar.gz']]
    : [['local-x86-64','x86-64 .img.gz'],['local-raw-x86-64','x86-64 .img']], '选择本地镜像格式')
  form.querySelector('button').textContent=isLxc()?'预览 LXC 网络计划':'创建实例'
  form.querySelector('button').disabled=!isLxc()&&!active()
  $('#import button').disabled=isLxc()||!active()
}
function chooseBridges() {
  setChoices($('#create [name=bridge]'),bridges.map(v=>[v,v]),'选择已有 OVS 网桥')
}
function renderArtifacts(all) {
  const pick=all.filter(a=>a.cached&&(isLxc()?a.kind==='rootfs':a.kind==='image'))
  if(info.demo)pick.push({id:isLxc()?'openwrt-rootfs-x86-64':'demo-image',name:'演示镜像（无实际下载）'})
  setChoices($('#create [name=imageId]'),pick.map(a=>[a.id,a.name]),'先下载或导入镜像')
  $('#artifacts').replaceChildren(...all.filter(a=>!isLxc()||a.kind!=='image').map(a=>item(a.name,
    [a.version,a.format,a.cached?'已入库':a.url?'尚未下载':'本地导入'].filter(Boolean).join(' · '),
    a.url&&!a.cached?[button('下载',async()=>track(await post('dependencies/'+a.id+'/download')))]:[])))
}
async function load() {
  info=await api('status')
  renderStatus()
  const [b,a,i]=await Promise.allSettled([api('bridges'),api('dependencies'),api('instances')])
  if(b.status==='fulfilled'){bridges=b.value||[];chooseBridges()}
  else{bridges=[];chooseBridges();notice(b.reason.message,true)}
  if(a.status==='fulfilled')renderArtifacts(a.value||[])
  if(i.status==='fulfilled')renderInstances(i.value.instances||[])
}
function modal(title, content) {
  $('#modalTitle').textContent=title
  $('#modalBody').replaceChildren(...content)
  if(!$('#modal').open)$('#modal').showModal()
}
function renderInstances(rows) {
  entries=rows
  const el=$('#instances')
  if(!rows.length){el.replaceChildren(node('p',isLxc()?'LXC 预览：未管理实际容器。':'尚无实例。','muted'));return}
  el.replaceChildren(...rows.map(({config:c,state,connected})=>{
    const actions=[]
    if(c.hold==='network')actions.push(button('映射网桥',()=>networkReview(c)))
    else if(!c.hold&&state==='stopped')actions.push(button('断网启动',()=>act(c,'start')))
    else if(state==='running') {
      actions.push(button('关机',()=>act(c,'stop')),button('控制台说明',()=>consolePlan(c)))
      if(c.trialUntil&&Date.parse(c.trialUntil)>Date.now())actions.push(button('确认保留',()=>act(c,'confirm'),'primary'))
      if(connected)actions.push(button('断开网卡',()=>act(c,'disconnect')))
      else actions.push(button('试接 OVS',()=>connect(c)))
    }
    if(state==='stopped'&&!c.hold) actions.push(button('整机导出',async()=>track(await post('instances/'+c.id+'/export'))))
    return item(c.name,[stateLabel[state]||state,c.bridge,c.address||'上游 DHCP',connected?'已接入':'断网'].join(' · '),actions)
  }))
}
async function act(c,action,value) {await post('instances/'+c.id+'/'+action,value);$('#modal').close();await load()}
async function consolePlan(c) {
  const plan=await post('instances/'+c.id+'/console-plan')
  modal('断网初始化',[
    node('p','用飞牛虚拟机控制台登录来宾，并更改默认密码。已有备份只核对，不运行新机脚本。','muted'),
    ...(plan.script?[node('pre',plan.script)]:[]),
    node('pre',plan.check)
  ])
}
function networkReview(c) {
  const form=node('form',null,'fields'), field=node('label','选择新的 OVS 网桥'), input=node('select')
  setChoices(input,bridges.map(v=>[v,v]));input.required=true;field.append(input)
  const macLabel=node('label','MAC（留空保留原值）'), macField=node('input');macLabel.append(macField)
  const submit=node('button','保存映射','primary');submit.type='submit';form.append(field,macLabel,submit)
  form.addEventListener('submit',e=>{e.preventDefault();act(c,'review',{bridge:input.value,mac:macField.value}).catch(err=>notice(err.message,true))})
  modal('确认目标网桥',[node('p','复用旧 MAC 前先停止旧机器。导入后仍需到来宾核对 DHCP 和 IP。','muted'),form])
}
function connect(c) {
  const wrap=node('div',null,'checks'), a=node('input'), b=node('input');a.type=b.type='checkbox'
  const one=node('label','已确认来宾不会分发 DHCP/RA'),two=node('label','已确认 IP/MAC 不冲突');one.prepend(a);two.prepend(b)
  const next=button('试接 75 秒',async()=>{
    if(!a.checked||!b.checked)throw new Error('完成两项来宾检查后才能接入')
    await act(c,'connect',{dhcpDisabled:true,addressChecked:true})
  },'primary')
  wrap.append(one,two,next);modal('试接已有 OVS 网桥',[wrap])
}
function track(j) {
  jobs.set(j.id,j);renderJobs()
}
function renderJobs() {
  $('#jobsWrap').hidden=!jobs.size
  $('#jobs').replaceChildren(...[...jobs.values()].map(j=>item(j.kind,j.error||(j.status==='done'?'已完成':j.total>0?Math.round(j.done/j.total*100)+'%':'处理中…'))))
  $('#exports').replaceChildren(...[...jobs.values()].filter(j=>j.kind==='export'&&j.status==='done').map(j=>item('整机迁移包',j.id,[button('保存到电脑',()=>downloadExport(j))])))
}
async function downloadExport(j) {
  const file=await fetchAuth('exports/'+j.id)
  const name='router-'+j.id+'.fnrb'
  if(window.showSaveFilePicker&&file.body) {
    const out=await window.showSaveFilePicker({suggestedName:name})
    await file.body.pipeTo(await out.createWritable());return
  }
  const size=Number(file.headers.get('Content-Length'))
  if(!size||size>64*1024*1024){await file.body?.cancel();throw new Error('文件较大，请用支持流式保存的桌面浏览器')}
  const url=URL.createObjectURL(await file.blob());const a=node('a')
  a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),5000)
}
onForm('#loginform',async()=>{
  key=$('#key').value.trim()
  try{await load();$('#login').hidden=true;$('#workspace').hidden=false;$('#signout').hidden=false;$('#key').value='';go('overview')}
  catch(e){key='';throw e}
})
onForm('#create',async d=>{
  const mode=d.get('addressMode')
  const data={name:d.get('name'),bridge:d.get('bridge'),imageId:d.get('imageId'),addressMode:mode,mac:d.get('mac'),memoryMiB:Number(d.get('memoryMiB')),vcpus:Number(d.get('vcpus'))}
  if(mode==='static')Object.assign(data,{address:d.get('address'),gateway:d.get('gateway'),dns:d.get('dns').split(',').map(s=>s.trim()).filter(Boolean)})
  if(isLxc()) {
    const plan=await post('lxc/plan',data)
    modal('LXC 网络计划（不执行）',[
      node('p','现有网桥：'+plan.bridge+' · 初始断网 · 不修改飞牛网口'),
      ...[...(plan.steps||[]),...(plan.warnings||[])].map(t=>node('p',t,'caption'))
    ]);return
  }
  track(await post('instances',data))
})
onForm('#artifactImport',async d=>{
  const kind=d.get('kind'),path=isLxc()?'local-rootfs-x86-64':kind
  await api('dependencies/'+path+'/import',{method:'POST',body:d.get('file'),headers:{'X-Artifact-SHA256':d.get('digest')}})
  notice('镜像校验通过，已入库。');await load()
})
onForm('#import',async d=>{
  await api('import',{method:'POST',body:d.get('file')});notice('已导入为新实例，需要重新检查网桥。');await load();go('network')
})
$$('[data-target]').forEach(el=>el.addEventListener('click',()=>go(el.dataset.target)))
$('#signout').addEventListener('click',()=>location.reload())
$('#close').addEventListener('click',()=>$('#modal').close())
$('#refresh').addEventListener('click',()=>load().catch(e=>notice(e.message,true)))
$('#create [name=addressMode]').addEventListener('change',e=>$$('[data-static]').forEach(el=>el.hidden=e.target.value==='dhcp'))
setInterval(async()=>{
  if(!key||!jobs.size)return
  let ended=false
  for(const [id,job] of jobs)if(job.status==='running'){
    try {const next=await api('jobs/'+id);jobs.set(id,next);ended||=next.status!=='running'}
    catch(e){jobs.set(id,{...job,status:'failed',error:e.message})}
  }
  renderJobs();if(ended)await load().catch(e=>notice(e.message,true))
},1500)
