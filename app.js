import './foliate/view.js'
import { Overlayer } from './foliate/overlayer.js'

const $ = s => document.querySelector(s)
const enc = new TextEncoder()

// ---------- error log (tap the "Library" title 5 times to see it)
const logLines = JSON.parse(localStorage.getItem('log') || '[]')
const log = msg => {
    logLines.push(new Date().toISOString().slice(5, 19) + ' ' + msg)
    localStorage.setItem('log', JSON.stringify(logLines.slice(-80)))
}
addEventListener('error', e => log(`${e.message} @ ${e.filename}:${e.lineno}`))
addEventListener('unhandledrejection', e => log('promise: ' + (e.reason?.stack || e.reason)))
let taps = []
$('#lib-title').addEventListener('click', () => {
    taps = [...taps.filter(t => Date.now() - t < 2000), Date.now()]
    if (taps.length >= 5) { $('#log').textContent = logLines.join('\n') || '(empty)'; $('#log').hidden = false; taps = [] }
})
$('#log').addEventListener('click', () => $('#log').hidden = true)

let toastTimer
const toast = msg => {
    $('#toast').textContent = msg
    $('#toast').classList.add('show')
    clearTimeout(toastTimer)
    toastTimer = setTimeout(() => $('#toast').classList.remove('show'), 3500)
}

// ---------- tiny IndexedDB key/value store
const dbp = new Promise((ok, fail) => {
    const r = indexedDB.open('inkwell', 1)
    r.onupgradeneeded = () => r.result.createObjectStore('kv')
    r.onsuccess = () => ok(r.result)
    r.onerror = () => fail(r.error)
})
const idb = async (mode, fn) => {
    const db = await dbp
    return new Promise((ok, fail) => {
        const t = db.transaction('kv', mode)
        const req = fn(t.objectStore('kv'))
        t.oncomplete = () => ok(req.result)
        t.onerror = () => fail(t.error)
    })
}
const get = k => idb('readonly', s => s.get(k))
const put = (k, v) => idb('readwrite', s => s.put(v, k))
const del = k => idb('readwrite', s => s.delete(k))

// ---------- crypto: the password becomes the AES key; files are 12-byte nonce + AES-GCM ciphertext
let keyRaw, aesKey
const derive = async pass => {
    const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits'])
    return new Uint8Array(await crypto.subtle.deriveBits(
        { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode('inkwell-library'), iterations: 600000 }, base, 256))
}
const useKey = async raw => {
    keyRaw = raw
    aesKey = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt'])
}
const unseal = async buf => {
    const b = new Uint8Array(buf)
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12) }, aesKey, b.subarray(12))
}

// ---------- state
let books = []
let progress = {}   // id -> { cfi, fraction, ext, at }  never removed, so a removed download keeps its place
let saved = {}      // id -> sig of the copy in OPFS, set when the whole book is there
const sig = b => b.chunks.map(c => c[0]).join('')   // chunk names follow the content, so a new copy has a new sig
let partial = {}    // id -> sig of the copy a download was started for
let favs = {}       // id -> time it was added to Favorites
let notes = {}      // id -> [{ value: cfi, color, text, note, page, where, frac, at }]  highlights and notes, saved on this iPad (IndexedDB) and kept forever
let settings = { size: 100, theme: 'light', font: 'serif' }
const covers = new Map()   // id -> object URL

const loadCatalog = async () => {
    try {
        const res = await fetch('catalog.bin', { cache: 'no-store' })
        if (!res.ok) throw new Error('HTTP ' + res.status)
        const buf = await res.arrayBuffer()
        let cat
        try { cat = JSON.parse(new TextDecoder().decode(await unseal(buf))) }
        catch { return 'badkey' }
        await put('catalog', cat)
        return cat
    } catch (e) {
        log('catalog offline: ' + e)
        return (await get('catalog')) || 'offline'
    }
}

// ---------- start
const start = async () => {
    navigator.serviceWorker?.register('sw.js').catch(e => log('sw: ' + e))
    navigator.storage?.persist?.().catch(() => {})
    progress = (await get('progress')) || {}
    saved = (await get('saved')) || {}
    partial = (await get('partial')) || {}
    favs = (await get('favs')) || {}
    notes = (await get('notes')) || {}
    settings = { ...settings, ...(await get('settings')) }
    const stored = await get('key')
    const fromLink = new URLSearchParams(location.hash.slice(1)).get('p')
    if (stored) await useKey(stored)
    else if (fromLink) await useKey(await derive(fromLink))
    else return showGate()
    const cat = await loadCatalog()
    if (cat === 'badkey') return showGate('That password did not work. Try again.')
    if (cat === 'offline') return showGate('Connect to the internet the first time you open your library.')
    if (!stored) await put('key', keyRaw)
    books = cat.books
    showLibrary()
}

const showGate = msg => {
    if (msg) $('#gate-text').textContent = msg
    $('#gate').hidden = false
    $('#library').hidden = true
}
$('#gate-form').addEventListener('submit', async e => {
    e.preventDefault()
    const typed = $('#gate-pass').value.trim()
    if (!typed) return
    $('#gate-text').textContent = 'Opening...'
    for (const pass of new Set([typed, typed.toLowerCase()])) {
        await useKey(await derive(pass))
        const cat = await loadCatalog()
        if (cat === 'offline') return $('#gate-text').textContent = 'No internet. Connect and try again.'
        if (cat !== 'badkey') {
            await put('key', keyRaw)
            books = cat.books
            $('#gate').hidden = true
            return showLibrary()
        }
    }
    $('#gate-text').textContent = 'That password did not work. Try again.'
})

// ---------- library
const standalone = navigator.standalone || matchMedia('(display-mode: standalone)').matches
const isApple = /iPad|iPhone/.test(navigator.userAgent) || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1)

const showLibrary = async () => {
    $('#library').hidden = false
    $('#install').hidden = standalone || !isApple || localStorage.getItem('installHidden') === '1'
    onlineBanner()
    render()
    // forget saved books whose file is gone (storage cleared) or was replaced by a new copy;
    // a replaced book downloads again, her place is kept (progress is separate)
    const root = await navigator.storage.getDirectory()
    let changed = false
    for (const id of Object.keys(saved)) {
        const b = books.find(x => x.id === id)
        const ok = b && saved[id] === sig(b) && await root.getFileHandle(b.f).then(() => true, () => false)
        if (!ok) {
            if (b) await root.removeEntry(b.f).catch(() => {})
            delete saved[id]
            changed = true
        }
    }
    if (changed) { await put('saved', saved); render() }
}
$('#install-close').addEventListener('click', () => { localStorage.setItem('installHidden', '1'); $('#install').hidden = true })
const onlineBanner = () => {
    $('#status').hidden = navigator.onLine
    $('#status').textContent = "You're offline. Books saved on this iPad still open."
}
addEventListener('online', onlineBanner)
addEventListener('offline', onlineBanner)

const hue = s => [...s].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 7) % 360

const card = b => {
    const el = document.createElement('button')
    el.className = 'book'
    el.dataset.id = b.id
    const cover = document.createElement('div')
    cover.className = 'cover'
    const made = document.createElement('div')
    made.className = 'made'
    const h = hue(b.id)
    made.style.background = `linear-gradient(160deg, hsl(${h} 35% 38%), hsl(${(h + 40) % 360} 40% 22%))`
    made.append(Object.assign(document.createElement('b'), { textContent: b.title }),
        Object.assign(document.createElement('i'), { textContent: b.author }))
    cover.append(made)
    const url = covers.get(b.id)
    if (url) cover.append(Object.assign(document.createElement('img'), { src: url, alt: '' }))
    else loadCover(b)
    if (favs[b.id]) cover.append(Object.assign(document.createElement('i'), { className: 'fav', textContent: '\u2665', title: 'Favorite' }))
    const badge = document.createElement('span')
    cover.append(badge)
    el.append(cover)
    const meta = document.createElement('div')
    meta.className = 'meta'
    meta.append(Object.assign(document.createElement('div'), { className: 't', textContent: b.title }),
        Object.assign(document.createElement('div'), { className: 'a', textContent: b.author }))
    const p = progress[b.id]?.fraction
    if (p) {
        const bar = document.createElement('div')
        bar.className = 'prog'
        bar.append(Object.assign(document.createElement('i'), { style: `width:${Math.round(p * 100)}%` }))
        meta.append(bar)
    }
    el.append(meta)
    paintBadge(b, badge)
    return el
}

const paintBadge = (b, badge) => {
    const job = jobs.get(b.id)
    if (job) { badge.className = 'ring'; badge.style.setProperty('--p', job.at / b.size); badge.textContent = ''; return }
    badge.className = saved[b.id] ? 'badge saved' : 'badge'
    badge.textContent = saved[b.id] ? '\u2713' : '\u2601\uFE0E'
    badge.title = saved[b.id] ? 'Saved on this iPad' : 'Not saved yet'
}
const repaint = b => document.querySelectorAll(`.book[data-id="${CSS.escape(b.id)}"] .cover > span`).forEach(s => paintBadge(b, s))

const loadCover = async b => {
    if (covers.has(b.id)) return
    covers.set(b.id, null)   // only try once per session
    try {
        let blob = await get('cover:' + b.id)
        if (b.cover && (!blob || await get('cover-of:' + b.id) !== b.cover)) {   // none yet, or the book got a new cover
            const res = await fetch('data/' + b.cover).catch(e => { if (!blob) throw e })
            if (res?.ok) {
                blob = new Blob([await unseal(await res.arrayBuffer())], { type: 'image/jpeg' })
                await put('cover:' + b.id, blob)
                await put('cover-of:' + b.id, b.cover)
            } else if (!blob) return covers.delete(b.id)
        }
        if (!blob) return
        const url = URL.createObjectURL(blob)
        covers.set(b.id, url)
        document.querySelectorAll(`.book[data-id="${CSS.escape(b.id)}"] .cover`).forEach(c =>
            c.querySelector('img') || c.insertBefore(Object.assign(document.createElement('img'), { src: url, alt: '' }), c.querySelector('span')))
    } catch (e) {
        covers.delete(b.id)
        log('cover ' + b.id + ': ' + e)
    }
}

const render = () => {
    const q = $('#search').value.trim().toLowerCase()
    const sort = $('#sort').value
    const list = books.filter(b => !q || (b.title + ' ' + b.author).toLowerCase().includes(q))
    const cmp = {
        title: (a, b) => a.title.localeCompare(b.title),
        author: (a, b) => a.author.localeCompare(b.author) || a.title.localeCompare(b.title),
        added: (a, b) => b.added - a.added,
    }[sort]
    $('#grid').replaceChildren(...list.sort(cmp).map(card))
    $('#empty').hidden = books.length > 0
    $('#empty').textContent = books.length ? '' : 'No books yet.'
    const recent = books.filter(b => progress[b.id]).sort((a, b) => progress[b.id].at - progress[a.id].at).slice(0, 12)
    $('#continue-section').hidden = !recent.length || !!q
    $('#continue').replaceChildren(...recent.map(card))
    const fav = books.filter(b => favs[b.id]).sort((a, b) => favs[b.id] - favs[a.id])
    $('#fav-section').hidden = !fav.length || !!q
    $('#favs').replaceChildren(...fav.map(card))
    const left = books.filter(b => !saved[b.id]).length
    $('#save-all').hidden = !books.length
    $('#save-all').disabled = !left || jobs.size > 0
    $('#save-all').textContent = jobs.size ? `Saving... (${jobs.size} left)` : left ? 'Save all' : 'All saved \u2713'
}
$('#search').addEventListener('input', render)
$('#sort').value = localStorage.getItem('sort') || 'title'
$('#sort').addEventListener('change', () => { localStorage.setItem('sort', $('#sort').value); render() })

// tap a cover to read; tap its little badge, or hold the book, for save/remove
let holdTimer, held = false
const bookOf = e => books.find(b => b.id === e.target.closest('.book')?.dataset.id)
for (const area of [$('#grid'), $('#continue'), $('#favs')]) {
    area.addEventListener('click', e => {
        const b = bookOf(e)
        if (!b || held) return
        if (e.target.closest('.badge, .ring')) openSheet(b)
        else openBook(b)
    })
    area.addEventListener('pointerdown', e => {
        held = false
        const b = bookOf(e)
        if (b) holdTimer = setTimeout(() => { held = true; openSheet(b) }, 550)
    })
    for (const ev of ['pointerup', 'pointercancel', 'pointerleave', 'scroll'])
        area.addEventListener(ev, () => clearTimeout(holdTimer), true)
    area.addEventListener('contextmenu', e => e.preventDefault())
}

let sheetBook
const openSheet = b => {
    sheetBook = b
    $('#sheet-title').textContent = b.title
    $('#sheet-author').textContent = [b.author, (b.size / 1048576).toFixed(1) + ' MB'].filter(Boolean).join(' \u00b7 ')
    $('#sheet-desc').textContent = b.desc || ''
    $('#sheet-desc').hidden = !b.desc
    $('#sheet-fav').textContent = favs[b.id] ? 'Remove from Favorites' : 'Add to Favorites'
    $('#sheet-save').textContent = jobs.has(b.id) ? 'Saving...' : saved[b.id] ? 'Remove from this iPad' : 'Save to this iPad'
    $('#sheet').hidden = false
}
$('#sheet-close').addEventListener('click', () => $('#sheet').hidden = true)
$('#sheet').addEventListener('click', e => { if (e.target.id === 'sheet') $('#sheet').hidden = true })
$('#sheet-read').addEventListener('click', () => { $('#sheet').hidden = true; openBook(sheetBook) })
const toggleFav = async b => {
    if (favs[b.id]) delete favs[b.id]
    else favs[b.id] = Date.now()
    await put('favs', favs)
    $('#r-fav-btn').classList.toggle('on', !!favs[b.id])
    $('#r-fav-btn').textContent = favs[b.id] ? '\u2665' : '\u2661'
    return !!favs[b.id]
}
$('#sheet-fav').addEventListener('click', async () => { $('#sheet').hidden = true; await toggleFav(sheetBook); render() })
$('#r-fav-btn').addEventListener('click', async () => toast(await toggleFav(book) ? 'Added to Favorites' : 'Removed from Favorites'))
$('#sheet-save').addEventListener('click', async () => {
    const b = sheetBook
    $('#sheet').hidden = true
    if (jobs.has(b.id)) return
    if (saved[b.id]) {
        if (!confirm(`Remove "${b.title}" from this iPad? Your place in the book is kept.`)) return
        const root = await navigator.storage.getDirectory()
        await root.removeEntry(b.f).catch(() => {})
        delete saved[b.id]
        await put('saved', saved)
        render()
        toast('Removed. You can save it again anytime.')
    } else {
        download(b).then(() => toast(`"${b.title}" is saved on this iPad.`), () => {})
    }
})
$('#save-all').addEventListener('click', () => {
    if (!navigator.onLine) return toast('Connect to the internet to save books.')
    books.filter(b => !saved[b.id]).forEach(b => download(b).catch(() => {}))
})

// ---------- downloads, one at a time in a worker
const worker = new Worker('dl.js')
const jobs = new Map()   // id -> job, in order
let current = null, busyBook = null
const download = (b, first = false) => {
    if (saved[b.id]) return Promise.resolve()
    let job = jobs.get(b.id)
    if (!job) {
        job = { b, at: 0 }
        job.promise = new Promise((ok, fail) => { job.ok = ok; job.fail = fail })
        jobs.set(b.id, job)
    }
    if (first && job !== current) {   // the book she tapped jumps the queue
        jobs.delete(b.id)
        const rest = [...jobs]
        jobs.clear()
        jobs.set(b.id, job)
        rest.forEach(([k, v]) => jobs.set(k, v))
    }
    pump()
    render()
    return job.promise
}
const pump = () => {
    if (current) return
    current = [...jobs.values()][0]
    if (!current) return
    const { id, f, chunks } = current.b
    const fresh = partial[id] !== sig(current.b)   // half a download of an older copy must not be continued with the new one
    if (fresh) { partial[id] = sig(current.b); put('partial', partial).catch(() => {}) }
    worker.postMessage({ f, chunks, keyRaw, fresh })
}
worker.onmessage = async ({ data }) => {
    const job = current
    if (data.at != null) {
        job.at = data.at
        repaint(job.b)
        if (busyBook === job.b) $('#busy-bar').value = job.at / job.b.size
        return
    }
    current = null
    jobs.delete(job.b.id)
    if (data.done) {
        saved[job.b.id] = sig(job.b)
        await put('saved', saved)
        job.ok()
    } else {
        log(`download ${job.b.id}: ${data.error}`)
        if (busyBook !== job.b) toast(`Could not save "${job.b.title}". Check the internet and try again.`)
        job.fail(new Error(data.error))
    }
    render()
    pump()
}

const openBook = async b => {
    if (!saved[b.id]) {
        if (!navigator.onLine) return toast("This book isn't saved on this iPad yet. Connect to the internet to open it.")
        busyBook = b
        $('#busy-text').textContent = `Getting "${b.title}" ready...`
        $('#busy-bar').value = (jobs.get(b.id)?.at || 0) / b.size
        $('#busy').hidden = false
        try { await download(b, true) }
        catch { return toast('Could not get this book. Check the internet and try again.') }
        finally { busyBook = null; $('#busy').hidden = true }
    }
    const root = await navigator.storage.getDirectory()
    let file
    try { file = await (await root.getFileHandle(b.f)).getFile() }
    catch {
        delete saved[b.id]
        await put('saved', saved)
        return navigator.onLine ? openBook(b) : toast('This book is no longer on this iPad. Connect to the internet to get it again.')
    }
    openReader(b, file)
}

// ---------- reader
let view, book, ready = false, saveTimer, chromeTimer, lastHref
const THEMES = { light: ['#fbf8f2', '#222'], sepia: ['#f3e7cf', '#4a3b28'], dark: ['#121212', '#d8d2c8'] }
const FONTS = { serif: '"Iowan Old Style", Palatino, Georgia, serif', sans: '-apple-system, system-ui, sans-serif' }

const css = () => {
    const [, fg] = THEMES[settings.theme]
    return `
    html { color-scheme: ${settings.theme === 'dark' ? 'dark' : 'light'}; }
    html, body { background: transparent !important; color: ${fg} !important; }
    html { font-size: ${settings.size}% !important; }
    body, p, div, span, li, blockquote, td { font-family: ${FONTS[settings.font]} !important; }
    p, li, blockquote, dd { line-height: 1.55; text-align: justify; -webkit-hyphens: auto; hyphens: auto; widows: 2; orphans: 2; }
    pre { white-space: pre-wrap !important; }
    html, body { -webkit-user-select: none !important; user-select: none !important; -webkit-touch-callout: none !important; }
    ${settings.theme === 'dark' ? 'body * { color: inherit !important; background-color: transparent !important; } a { color: #9db8ff !important; }' : ''}`
}
const applySettings = () => {
    $('#reader').classList.remove(...Object.keys(THEMES))
    $('#reader').classList.add(settings.theme)
    view?.renderer.setStyles?.(css())
    document.querySelectorAll('#r-aa [data-theme]').forEach(b => b.classList.toggle('on', b.dataset.theme === settings.theme))
    document.querySelectorAll('#r-aa [data-font]').forEach(b => b.classList.toggle('on', b.dataset.font === settings.font))
    put('settings', settings)
}
$('#r-aa').addEventListener('click', e => {
    const t = e.target.closest('button')
    if (!t) return
    if (t.dataset.size) settings.size = Math.min(200, Math.max(70, settings.size + 10 * +t.dataset.size))
    if (t.dataset.theme) settings.theme = t.dataset.theme
    if (t.dataset.font) settings.font = t.dataset.font
    applySettings()
})

const PANELS = ['#r-toc', '#r-aa', '#r-notes', '#r-about']
const anyPanel = () => PANELS.some(p => !$(p).hidden)
const togglePanel = id => {
    const open = $(id).hidden
    PANELS.forEach(p => $(p).hidden = true)
    $(id).hidden = !open
    clearTimeout(chromeTimer)
    return open
}
const chrome = (on, autoHide = false) => {
    $('#reader').classList.toggle('chrome', on)
    clearTimeout(chromeTimer)
    if (!on) PANELS.forEach(p => $(p).hidden = true)
    if (on && autoHide) chromeTimer = setTimeout(() => chrome(false), 4000)
}
// left quarter = back a page, right quarter = forward, middle or top strip = show/hide the menu bars
const tapAt = (x, y) => {
    const w = innerWidth
    if (anyPanel()) return chrome(false)
    if (y < innerHeight * 0.15 || (x >= w * 0.25 && x <= w * 0.75)) chrome(!$('#reader').classList.contains('chrome'))
    else if (x < w * 0.25) { chrome(false); view.goLeft() }
    else { chrome(false); view.goRight() }
}
// pointer events, not click: iPad Safari often sends no click for taps on plain text
const onTap = (target, toPage, skip = () => false) => {
    let start
    target.addEventListener('pointerdown', e => { start = { x: e.clientX, y: e.clientY, t: Date.now() } })
    target.addEventListener('pointerup', e => {
        const s = start
        start = null
        if (!s || Math.hypot(e.clientX - s.x, e.clientY - s.y) > 12 || Date.now() - s.t > 500 || skip(e)) return   // a swipe or a hold
        const [x, y] = toPage(e.clientX, e.clientY)
        tapAt(x, y)
    })
}
$('#r-mini').addEventListener('click', () => chrome(true))
const keys = e => {
    if (e.target?.closest?.('textarea, input') || !$('#note-sheet').hidden) return
    if (e.key === 'ArrowLeft') view?.goLeft()
    else if (e.key === 'ArrowRight' || e.key === ' ') view?.goRight()
}
document.addEventListener('keydown', e => { if (!$('#reader').hidden) keys(e) })

const saveProgress = () => {
    clearTimeout(saveTimer)
    return put('progress', progress)
}

const openReader = async (b, file) => {
    book = b
    ready = false
    view = document.createElement('foliate-view')
    $('#view-host').replaceChildren(view)
    $('#library').hidden = true
    $('#reader').hidden = false
    $('#r-title').textContent = b.title
    $('#r-fav-btn').classList.toggle('on', !!favs[b.id])
    $('#r-fav-btn').textContent = favs[b.id] ? '\u2665' : '\u2661'
    try {
        await view.open(file)
    } catch (e) {
        log(`open ${b.id}: ${e?.stack || e}`)
        closeReader()
        return toast("This book can't be opened. It may be copy-protected.")
    }
    drawn.clear()
    view.addEventListener('draw-annotation', ({ detail: { draw, annotation, doc, range } }) => {
        if (annotation.temp) return draw(Overlayer.highlight, { color: '#7fb4ff' })
        drawn.set(annotation.value, { doc, range })
        draw(annotation.note ? withNote : Overlayer.highlight, { color: COLORS[annotation.color] || COLORS.yellow })
    })
    view.addEventListener('create-overlay', () => setTimeout(drawAll, 0))   // a chapter came on screen: draw its highlights
    view.addEventListener('load', ({ detail: { doc, index } }) => {
        onTap(doc, (x, y) => {
            const r = doc.defaultView.frameElement.getBoundingClientRect()
            return [r.left + x, r.top + y]
        }, e => {
            if (!$('#mark').hidden) { if (Date.now() - markAt > 600) closeMark(); return true }
            const hit = hitNote(doc, e.clientX, e.clientY)
            if (hit) { openMark({ doc, index, range: hit.range, existing: hit.a }); return true }
            return !!e.target.closest?.('a')
        })
        doc.addEventListener('keydown', keys)
        setupMarking(doc, index)
    })
    onTap(view, (x, y) => [x, y], () => { if ($('#mark').hidden) return false; closeMark(); return true })
    $('#r-about-btn').hidden = !b.desc
    $('#r-about-title').textContent = b.title
    $('#r-about-author').textContent = b.author || ''
    $('#r-about-desc').textContent = b.desc || ''
    view.addEventListener('relocate', ({ detail: d }) => {
        $('#r-slider').value = d.fraction
        lastHref = d.tocItem?.href
        $('#r-where').textContent = $('#r-mini').textContent = `${Math.round(d.fraction * 100)}%` + (d.tocItem?.label ? ` \u00b7 ${d.tocItem.label.trim()}` : '')
        if (!ready) return   // ignore the jump to the start while opening
        progress[b.id] = { cfi: d.cfi, fraction: d.fraction, ext: b.ext, at: Date.now() }
        clearTimeout(saveTimer)
        saveTimer = setTimeout(saveProgress, 400)
    })
    applySettings()
    buildToc(view.book.toc || [])
    const p = progress[b.id]
    try {
        if (p?.cfi && p.ext === b.ext) await view.init({ lastLocation: p.cfi })
        else {
            await view.init({ showTextStart: !p })
            if (p?.fraction) await view.goToFraction(p.fraction)   // same book, new file format: go by percent
        }
    } catch (e) {
        log(`restore ${b.id}: ${e}`)
        if (p?.fraction) await view.goToFraction(p.fraction).catch(() => {})
    }
    ready = true
    chrome(true, true)
    if (!b.cover && !covers.get(b.id)) {   // no cover in the catalog: take it from the book now that it is open
        Promise.resolve(view.book.getCover?.()).then(async blob => {
            if (!blob) return
            await put('cover:' + b.id, blob)
            covers.delete(b.id)
        }).catch(() => {})
    }
}

const buildToc = toc => {
    const make = items => {
        const ol = document.createElement('ol')
        for (const it of items) {
            const li = document.createElement('li')
            const btn = Object.assign(document.createElement('button'), { textContent: (it.label || '').trim() })
            btn.dataset.href = it.href
            btn.addEventListener('click', () => { view.goTo(it.href).catch(e => log('toc: ' + e)); chrome(false) })
            li.append(btn)
            if (it.subitems?.length) li.append(make(it.subitems))
            ol.append(li)
        }
        return ol
    }
    $('#r-toc-list').replaceChildren(...make(toc).children)
    $('#r-toc-btn').hidden = !toc.length
}
$('#r-toc-btn').addEventListener('click', () => {
    togglePanel('#r-toc')
    document.querySelectorAll('#r-toc-list button').forEach(b => b.classList.toggle('here', b.dataset.href === lastHref))
    $('#r-toc-list .here')?.scrollIntoView({ block: 'center' })
})
$('#r-aa-btn').addEventListener('click', () => togglePanel('#r-aa'))
$('#r-about-btn').addEventListener('click', () => togglePanel('#r-about'))
$('#r-notes-btn').addEventListener('click', () => { if (togglePanel('#r-notes')) renderNotes() })
$('#r-slider').addEventListener('input', e => view?.goToFraction(+e.target.value))
$('#r-slider').addEventListener('pointerdown', () => clearTimeout(chromeTimer))

const closeReader = async () => {
    await saveProgress()
    view?.close()
    view?.remove()
    closeMark()
    $('#note-sheet').hidden = true
    view = null
    chrome(false)
    $('#reader').hidden = true
    $('#library').hidden = false
    render()
}
$('#r-back').addEventListener('click', closeReader)
document.addEventListener('visibilitychange', () => { if (document.hidden) saveProgress() })

// ---------- highlights and notes
// iOS's own Copy / Look Up / Share menu is switched off inside books (it is not ours and can't be changed). Instead:
// hold a word for half a second, drag to mark more, let go -> Inkwell's own menu: highlight colors, Note, Copy.
// Tap a highlight to change its color, edit its note or remove it. Everything is saved on this iPad right away.
const COLORS = { yellow: '#f7d54a', green: '#7fd38a', blue: '#7fb4ff', pink: '#ff9ec4' }
const drawn = new Map()   // cfi -> { doc, range } of highlights on screen (to tap them)
const bookNotes = () => (notes[book.id] ||= [])
const saveNotes = () => put('notes', notes).catch(e => { log('notes: ' + e); toast('Could not save. Is the iPad full?') })
const drawAll = () => { if (view) for (const a of bookNotes()) if (!a.page) view.addAnnotation(a).catch(() => {}) }
const SVG = 'http://www.w3.org/2000/svg'
const withNote = (rects, options) => {   // a highlight with a note: a small dot at its start
    const g = document.createElementNS(SVG, 'g')
    g.append(Overlayer.highlight(rects, options))
    const r = rects[0]
    if (r) {
        const c = document.createElementNS(SVG, 'circle')
        Object.entries({ cx: r.left, cy: r.top, r: 6, fill: '#e0476b', stroke: '#fff', 'stroke-width': 1.5 }).forEach(([k, v]) => c.setAttribute(k, v))
        g.append(c)
    }
    return g
}
const hitNote = (doc, x, y) => {
    for (const a of bookNotes()) {
        const d = drawn.get(a.value)
        if (!d || d.doc !== doc) continue
        for (const r of d.range.getClientRects())
            if (x >= r.left - 3 && x <= r.right + 3 && y >= r.top - 3 && y <= r.bottom + 3) return { a, range: d.range }
    }
    return null
}
const wordAt = (doc, x, y) => {   // the word under the finger (selection itself is off, so this is found by hand)
    const el = doc.elementFromPoint(x, y)
    if (!el || el === doc.body || el === doc.documentElement) return null
    const walker = doc.createTreeWalker(el, NodeFilter.SHOW_TEXT)
    const r = doc.createRange()
    for (let n; (n = walker.nextNode());) {
        const re = /[\p{L}\p{N}'\u2019-]+/gu
        for (let m; (m = re.exec(n.data));) {
            r.setStart(n, m.index)
            r.setEnd(n, m.index + m[0].length)
            for (const b of r.getClientRects())
                if (x >= b.left - 2 && x <= b.right + 2 && y >= b.top - 2 && y <= b.bottom + 2) return r.cloneRange()
        }
    }
    return null
}
let tempValue = null, markCtx = null, markAt = 0
const showTemp = (index, range) => {
    const value = view.getCFI(index, range)
    if (tempValue && tempValue !== value) view.deleteAnnotation({ value: tempValue }).catch(() => {})
    tempValue = value
    view.addAnnotation({ value, temp: true }).catch(() => {})
}
const setupMarking = (doc, index) => {
    let hold = null, marking = null, frame = 0
    doc.addEventListener('contextmenu', e => e.preventDefault())
    doc.addEventListener('touchstart', e => {
        clearTimeout(hold?.timer)
        hold = null
        if (e.touches.length !== 1 || !$('#mark').hidden) return
        const { clientX: x, clientY: y } = e.touches[0]
        hold = { x, y, timer: setTimeout(() => {
            const w = wordAt(doc, x, y)
            if (!w) return
            marking = { anchor: w, range: w }
            showTemp(index, w)
        }, 550) }      // longer than a tap (500 ms), so a hold never also turns the page
    }, { capture: true, passive: true })
    doc.addEventListener('touchmove', e => {
        const t = e.touches[0]
        if (marking) {                                   // dragging to mark more: the page must not turn
            e.preventDefault()
            e.stopImmediatePropagation()
            cancelAnimationFrame(frame)
            frame = requestAnimationFrame(() => {
                const w = wordAt(doc, t.clientX, t.clientY)
                if (!w || !marking) return
                const r = doc.createRange()
                const a = marking.anchor
                if (w.compareBoundaryPoints(Range.START_TO_START, a) < 0) { r.setStart(w.startContainer, w.startOffset); r.setEnd(a.endContainer, a.endOffset) }
                else { r.setStart(a.startContainer, a.startOffset); r.setEnd(w.endContainer, w.endOffset) }
                marking.range = r
                showTemp(index, r)
            })
            return
        }
        if (hold && Math.hypot(t.clientX - hold.x, t.clientY - hold.y) > 10) { clearTimeout(hold.timer); hold = null }
    }, { capture: true, passive: false })
    const end = () => {
        clearTimeout(hold?.timer)
        hold = null
        cancelAnimationFrame(frame)
        if (!marking) return
        const range = marking.range
        marking = null
        openMark({ doc, index, range })
    }
    doc.addEventListener('touchend', end, true)
    doc.addEventListener('touchcancel', end, true)
}
const openMark = ctx => {
    markCtx = ctx
    markAt = Date.now()
    if (!ctx.existing) showTemp(ctx.index, ctx.range)
    const m = $('#mark')
    m.querySelector('[data-act="delete"]').hidden = !ctx.existing
    m.hidden = false
    const fr = ctx.doc.defaultView.frameElement.getBoundingClientRect()
    const rr = ctx.range.getBoundingClientRect()
    const w = m.offsetWidth, h = m.offsetHeight
    let top = fr.top + rr.top - h - 12
    if (top < 10) top = fr.top + rr.bottom + 12
    m.style.left = Math.max(10, Math.min(innerWidth - w - 10, fr.left + rr.left + rr.width / 2 - w / 2)) + 'px'
    m.style.top = Math.max(10, Math.min(innerHeight - h - 10, top)) + 'px'
}
const closeMark = () => {
    $('#mark').hidden = true
    if (tempValue && view) view.deleteAnnotation({ value: tempValue }).catch(() => {})
    tempValue = null
    markCtx = null
    drawAll()   // a saved highlight under the blue marking comes back
}
const newNote = ctx => ({
    value: view.getCFI(ctx.index, ctx.range), color: 'yellow', text: ctx.range.toString().replace(/\s+/g, ' ').trim().slice(0, 500),
    note: '', where: view.lastLocation?.tocItem?.label?.trim() || '', frac: view.lastLocation?.fraction || 0, at: Date.now(),
})
$('#mark').addEventListener('click', async e => {
    const btn = e.target.closest('button')
    const ctx = markCtx
    if (!btn || !ctx) return
    const list = bookNotes()
    let a = ctx.existing
    if (btn.dataset.color) {
        if (!a) { a = newNote(ctx); list.push(a) }
        a.color = btn.dataset.color
        await saveNotes()
        closeMark()
    } else if (btn.dataset.act === 'note') {
        const fresh = !a
        if (fresh) a = newNote(ctx)
        closeMark()
        openNote(a, fresh)
    } else if (btn.dataset.act === 'copy') {
        const text = ctx.range.toString()
        closeMark()
        navigator.clipboard?.writeText(text).then(() => toast('Copied'), () => toast('Could not copy'))
    } else if (btn.dataset.act === 'delete' && a) {
        notes[book.id] = list.filter(x => x !== a)
        drawn.delete(a.value)
        view.deleteAnnotation(a).catch(() => {})
        await saveNotes()
        closeMark()
        toast('Highlight removed')
    }
})
let noteFor = null, noteFresh = false
const openNote = (a, fresh) => {
    noteFor = a
    noteFresh = fresh
    $('#note-quote').textContent = a.text ? `\u201c${a.text}\u201d` : (a.where ? `Page note \u00b7 ${a.where}` : 'Page note')
    $('#note-text').value = a.note || ''
    $('#note-sheet').hidden = false
    setTimeout(() => $('#note-text').focus(), 50)
}
$('#note-cancel').addEventListener('click', () => { $('#note-sheet').hidden = true; noteFor = null })
$('#note-save').addEventListener('click', async () => {
    const a = noteFor
    if (!a || !book) return
    a.note = $('#note-text').value.trim()
    const list = bookNotes()
    if (a.page && !a.note) notes[book.id] = list.filter(x => x !== a)   // an empty page note is just gone
    else if (noteFresh) list.push(a)
    $('#note-sheet').hidden = true
    noteFor = null
    await saveNotes()
    if (!a.page) view?.addAnnotation(a).catch(() => {})
    if (!$('#r-notes').hidden) renderNotes()
    toast('Note saved')
})
$('#r-page-note').addEventListener('click', () => {
    const loc = view?.lastLocation
    if (!loc?.cfi) return
    openNote({ value: loc.cfi, page: true, color: 'yellow', text: '', note: '', where: loc.tocItem?.label?.trim() || '',
        frac: loc.fraction || 0, at: Date.now() }, true)
})
const renderNotes = () => {
    const list = [...bookNotes()].sort((x, y) => x.frac - y.frac || x.at - y.at)
    $('#r-notes-empty').hidden = list.length > 0
    $('#r-notes-list').replaceChildren(...list.map(a => {
        const li = document.createElement('li')
        li.append(Object.assign(document.createElement('i'), { style: `background:${COLORS[a.color] || COLORS.yellow}` }))
        const go = Object.assign(document.createElement('button'), { className: 'go' })
        if (a.text) go.append(Object.assign(document.createElement('q'), { textContent: a.text.length > 160 ? a.text.slice(0, 160) + '\u2026' : a.text }))
        if (a.note) go.append(Object.assign(document.createElement('span'), { className: 'n', textContent: a.note }))
        go.append(Object.assign(document.createElement('span'), { className: 'where',
            textContent: `${a.page ? 'Page note' : 'Highlight'} \u00b7 ${Math.round(a.frac * 100)}%${a.where ? ' \u00b7 ' + a.where : ''}` }))
        go.addEventListener('click', () => { view.goTo(a.value).catch(e => log('note: ' + e)); chrome(false) })
        const edit = Object.assign(document.createElement('button'), { textContent: '\u270E', title: 'Edit note' })
        edit.addEventListener('click', () => openNote(a, false))
        li.append(go, edit)
        return li
    }))
}

start().catch(e => { log('start: ' + (e?.stack || e)); showGate('Something went wrong. Close the app and open it again.') })
