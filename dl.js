// Downloads one book: fetch each encrypted piece, decrypt it, write it into the app's private storage (OPFS).
// Runs in a worker because Safari only allows OPFS writes there. Resumes where it stopped.
onmessage = async ({ data: { f, chunks, keyRaw, fresh } }) => {
    try {
        const key = await crypto.subtle.importKey('raw', keyRaw, 'AES-GCM', false, ['decrypt'])
        const root = await navigator.storage.getDirectory()
        const handle = await (await root.getFileHandle(f, { create: true })).createSyncAccessHandle()
        try {
            if (fresh) await handle.truncate(0)
            const have = await handle.getSize()
            let at = 0
            for (const [name, len] of chunks) {
                if (at + len <= have) { at += len; continue }   // already written last time
                const res = await fetch(`data/${name}`)
                if (!res.ok) throw new Error(`HTTP ${res.status}`)
                const buf = new Uint8Array(await res.arrayBuffer())
                const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.subarray(0, 12) }, key, buf.subarray(12))
                handle.write(new Uint8Array(plain), { at })
                at += len
                postMessage({ at })
            }
            await handle.truncate(at)
            await handle.flush()
        } finally {
            await handle.close()
        }
        postMessage({ done: true })
    } catch (e) {
        postMessage({ error: String(e?.message || e) })
    }
}
