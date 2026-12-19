'use strict'

// Keep browser transfers distinct from manager jobs. A completed export job
// does not mean that the operator has saved the archive on this computer.
function transferView({ node, item, button, fetchAuth, notice, stale }) {
  const uploads = new Map(), downloads = new Map()

  function sizeLabel(bytes) {
    if (!Number.isSafeInteger(bytes) || bytes < 1) return ''
    if (bytes >= 1073741824) return (bytes / 1073741824).toFixed(2) + ' GiB'
    if (bytes >= 1048576) return (bytes / 1048576).toFixed(1) + ' MiB'
    return bytes.toLocaleString('zh-CN') + ' B'
  }

  // Keep a real file input for keyboard, drag-and-drop and mobile pickers.
  // The visual summary never reads the file or supplies a trusted digest.
  for (const input of document.querySelectorAll('input[type=file]')) {
    const frame = node('span', null, 'file-picker')
    const face = node('span', null, 'file-face')
    const meta = node('span', null, 'file-meta')
    const name = node('bdi', null, 'file-name')
    const size = node('span', null, 'file-size')
    face.setAttribute('aria-hidden', 'true')
    meta.append(name, size)
    face.append(node('span', '选择文件', 'file-action'), meta)
    input.before(frame)
    frame.append(input, face)
    function show(file) {
      const chars = Array.from(file?.name || '')
      name.textContent = chars.length > 52
        ? chars.slice(0, 27).join('') + '…' + chars.slice(-20).join('') : file?.name || '未选择'
      size.hidden = !file
      size.textContent = file ? sizeLabel(file.size) || '空文件' : ''
    }
    input.addEventListener('change', () => show(input.files[0]))
    input.form.addEventListener('reset', () => show())
    show(input.files[0])
  }

  function indicator(label) {
    const box = node('div', null, 'transfer')
    const detail = node('div', label, 'caption')
    const bar = node('progress')
    bar.setAttribute('aria-label', label)
    box.append(detail, bar)
    return { box, detail, bar }
  }

  // Fetch does not report verified upload progress. In particular, the
  // selected file's size tells us nothing about what the manager persisted.
  async function upload(form, file, send) {
    if (!file?.size) throw new Error('请选择非空文件。')
    const controller = new AbortController()
    const fields = [...form.querySelectorAll('input:enabled, select:enabled')]
    const { box } = indicator('正在提交，等待服务端校验确认。请勿重复操作。')
    box.setAttribute('role', 'status')
    form.after(box)
    form.dataset.uploading = ''
    for (const input of fields) input.disabled = true
    function release() {
      uploads.delete(form)
      delete form.dataset.uploading
      for (const input of fields) input.disabled = false
      box.remove()
    }
    uploads.set(form, { controller, release })
    try {
      return await send(controller.signal)
    } catch (err) {
      if (err instanceof TypeError || err.name === 'AbortError')
        throw new Error('未收到服务端确认，请先刷新核对，不要直接重复导入。')
      throw err
    } finally {
      if (uploads.get(form)?.controller === controller) release()
    }
  }

  // A failed or malformed listing is not proof that the archive directory is empty.
  const validID = (id) => typeof id === 'string' && /^[a-f0-9]{24}$/.test(id)
  function readIndex(data) {
    if (!Array.isArray(data?.exports) || !Number.isSafeInteger(data.limit) ||
        data.limit < 1 || data.limit > 80 || data.exports.length > data.limit ||
        typeof data.truncated !== 'boolean' || (data.truncated && data.exports.length !== data.limit))
      return null
    const seen = new Set()
    for (const entry of data.exports) {
      if (!validID(entry?.id) || seen.has(entry.id) ||
          !Number.isSafeInteger(entry.sizeBytes) || entry.sizeBytes < 1 ||
          typeof entry.modifiedAt !== 'string' || !Number.isFinite(Date.parse(entry.modifiedAt))) return null
      seen.add(entry.id)
    }
    return data
  }

  function renderExports(list, index, completed) {
    // The server orders files by modification time. A job can finish before
    // the refreshed list arrives; never infer a file time from the job.
    const tasks = new Map(completed.filter((job) => validID(job.id)).map((job) => [job.id, job]))
    const records = new Map(index?.exports.map((entry) => [entry.id, {
      ...entry, subject: tasks.get(entry.id)?.subject
    }]))
    const unlisted = [...tasks.values()].filter((job) => !records.has(job.id)).reverse()
    const rows = [...unlisted, ...records.values()].map(exportRow)
    for (const [id, { row }] of downloads) {
      // Keep a live cancel button even if a manual refresh omits this file.
      const detached = !records.has(id) && !tasks.has(id)
      row.toggleAttribute('data-detached', detached)
      if (detached) rows.unshift(row)
    }
    if (rows.length > 3) {
      const older = rows.splice(3)
      const more = node('details')
      more.open = list.querySelector('details')?.open || older.some((row) => row.querySelector('[data-cancel]'))
      more.append(node('summary', '其余 ' + older.length + ' 份迁移包'), ...older)
      rows.push(more)
    }
    list.replaceChildren(...rows)
  }

  function exportRow(job) {
    const existing = downloads.get(job.id)
    if (existing) return existing.row
    const save = button('保存到电脑', async () => {
      if (downloads.has(job.id) || stale()) return
      notice('')
      const controller = new AbortController()
      const status = indicator('正在核对迁移包响应…')
      const cancel = button('取消下载', () => {
        status.detail.textContent = '正在停止下载…'
        cancel.disabled = true
        controller.abort()
      })
      cancel.dataset.cancel = ''
      status.box.append(cancel)
      row.append(status.box)
      save.disabled = true
      downloads.set(job.id, { controller, row })
      try {
        const written = await receive(job.id, controller.signal, status, cancel)
        if (!controller.signal.aborted)
          notice(written ? '迁移包已保存到所选位置。' : '迁移包已交给浏览器。请在下载列表确认保存结果。')
      } catch (err) {
        // The lock screen owns its own notice, including gateway errors.
        if (downloads.get(job.id)?.controller !== controller) return
        if (controller.signal.aborted || err.name === 'AbortError') {
          notice('下载已取消，未确认保存完成。请检查所选位置。')
        } else if (err.name === 'SecurityError') {
          throw new Error('无法打开保存窗口，请在支持文件保存的安全页面中重试。')
        } else throw err
      } finally {
        if (downloads.get(job.id)?.controller === controller) {
          downloads.delete(job.id)
          status.box.remove()
          save.disabled = stale()
          if (row.hasAttribute('data-detached')) row.remove()
        }
      }
    })
    save.disabled = stale()
    const title = job.subject ? '本次导出 · ' + job.subject : '历史迁移包'
    const detail = job.modifiedAt
      ? '文件修改于 ' + new Date(job.modifiedAt).toLocaleString('zh-CN', { hour12: false }) +
        ' · ' + sizeLabel(job.sizeBytes)
      : '任务已完成，尚未在归档列表核实'
    const row = item(title, detail, [save])
    row.firstChild.append(node('div', 'ID ' + job.id, 'caption'))
    row.firstChild.id = 'export-' + job.id
    save.setAttribute('aria-describedby', row.firstChild.id)
    return row
  }

  async function receive(id, signal, status, cancel) {
    const name = 'router-' + id + '.fnrb'
    const file = await fetchAuth('exports/' + id, { signal }, 'application/octet-stream')
    const disposition = file.headers.get('Content-Disposition')
    const size = Number(file.headers.get('Content-Length'))
    const allowed = ['attachment; filename=' + name, 'attachment; filename="' + name + '"']
    const streaming = typeof window.showSaveFilePicker === 'function'
    if (file.status !== 200 || !file.body || !allowed.includes(disposition) ||
        (file.headers.has('Content-Length') && (!Number.isSafeInteger(size) || size < 3))) {
      file.body?.cancel().catch(() => {})
      throw new Error('迁移包响应不完整，未保存文件。')
    }
    if (!streaming && (!size || size > 64 * 1024 * 1024)) {
      file.body.cancel().catch(() => {})
      throw new Error('迁移包超过 64 MiB 或大小未知，请用支持流式保存的桌面浏览器。')
    }

    // .fnrb v1 is tar.gz. Only open a picker after inspecting the signature,
    // even when an error page was presented as an octet-stream attachment.
    const magic = [0x1f, 0x8b, 0x08], chunks = []
    const reader = file.body.getReader()
    let count = 0, out, aborting, lastUpdate = -Infinity
    function abortOutput() {
      if (typeof out?.abort === 'function' && !aborting) aborting = out.abort().catch(() => {})
      return aborting
    }
    function check() {
      if (signal.aborted) throw new DOMException('已取消下载', 'AbortError')
    }
    signal.addEventListener('abort', abortOutput, { once: true })
    try {
      while (true) {
        const { value, done } = await reader.read()
        check()
        if (done) break
        for (let i = 0; i < value.length && count + i < magic.length; i++)
          if (value[i] !== magic[count + i]) throw new Error('不是有效的迁移包，未保存文件。')
        count += value.length
        if (size && count > size) throw new Error('迁移包长度异常。')
        if (count < magic.length) {
          chunks.push(value)
          continue
        }
        if (streaming && !out) {
          status.detail.textContent = '请选择保存位置…'
          const target = await window.showSaveFilePicker({ suggestedName: name })
          check()
          out = await target.createWritable()
          check()
          for (const chunk of chunks) {
            await out.write(chunk)
            check()
          }
        }
        if (performance.now() - lastUpdate >= 160 || count === size) {
          lastUpdate = performance.now()
          if (size) {
            status.bar.max = size
            status.bar.value = count
            status.detail.textContent = '已接收 ' + Math.floor(100 * count / size) + '%，尚未确认保存。'
          } else status.detail.textContent = '正在接收迁移包，服务器未提供总大小。'
        }
        if (streaming) await out.write(value)
        else chunks.push(value)
        check()
      }
      if (count < magic.length || (size && count !== size)) throw new Error('迁移包下载不完整。')
      cancel.disabled = true
      status.detail.textContent = '已接收，正在完成保存…'
      if (out) {
        await out.close()
        check()
        return true
      }
      const url = URL.createObjectURL(new Blob(chunks, { type: 'application/octet-stream' }))
      const a = node('a')
      a.href = url
      a.download = name
      a.click()
      setTimeout(() => URL.revokeObjectURL(url), 5000)
      return false
    } catch (error) {
      await Promise.all([reader.cancel().catch(() => {}), abortOutput()])
      throw error
    } finally {
      signal.removeEventListener('abort', abortOutput)
      reader.releaseLock()
    }
  }

  function lock() {
    for (const { controller, release } of uploads.values()) {
      controller.abort()
      release()
    }
    for (const { controller } of downloads.values()) controller.abort()
    downloads.clear()
  }
  return {
    upload, readIndex, renderExports, lock, sizeLabel,
    get uploading() { return uploads.size > 0 },
    get busy() { return uploads.size + downloads.size > 0 }
  }
}
