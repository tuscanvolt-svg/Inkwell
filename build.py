"""Build the Inkwell site: encrypt every book in <REPOS>/Inkwell/books into data/ and write catalog.bin and sw.js.

Runs in the copied site folder (the watcher runs it before pushing to GitHub Pages).
Only encrypted files leave this machine. Encryption is deterministic, so unchanged books give the same files
and git pushes only what is new.
"""
import base64, hashlib, hmac, io, json, os, re, secrets, shutil, subprocess, sys, tempfile, time, zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
APP = Path(os.environ.get("TVOLTG_ROOT") or Path.home() / "Desktop" / "REPOS") / "Inkwell"
BOOKS = APP / "books"
SITE_URL = "https://tuscanvolt-svg.github.io/Inkwell/"
CHUNK = 8 << 20
MAX_SITE = 950 << 20   # GitHub Pages refuses sites over 1 GB
ITER = 600_000
NATIVE = {".epub", ".mobi", ".azw", ".azw3", ".kf8", ".prc", ".fb2", ".fbz", ".cbz", ".pdf"}
IMAGES = {".jpg", ".jpeg", ".png", ".webp", ".gif"}
DESC = ".txt"   # a same-name .txt next to a book is its description (shown before reading)


def passphrase():
    """The library password lives next to the books, never in the site. Made once."""
    f = APP / "library.key"
    if not f.is_file():
        alpha = "abcdefghjkmnpqrstuvwxyz23456789"
        f.write_text("-".join("".join(secrets.choice(alpha) for _ in range(4)) for _ in range(4)) + "\n")
        f.chmod(0o600)
    return f.read_text().strip()


def seal(key, data):
    """AES-GCM with a nonce derived from the content: same input, same output (keeps git pushes small)."""
    nonce = hmac.new(key, b"n" + data, hashlib.sha256).digest()[:12]
    return nonce + AESGCM(key).encrypt(nonce, data, None)


def epub_meta(path):
    """Title, author and cover bytes from an EPUB's package file."""
    with zipfile.ZipFile(path) as z:
        opf = ET.fromstring(z.read("META-INF/container.xml")).find(".//{*}rootfile").get("full-path")
        root = ET.fromstring(z.read(opf))
        text = lambda tag: (root.findtext(f".//{{http://purl.org/dc/elements/1.1/}}{tag}") or "").strip()
        items = root.findall(".//{*}manifest/{*}item")
        cover_id = next((m.get("content") for m in root.findall(".//{*}meta") if m.get("name") == "cover"), None)
        # explicit None checks: an Element with no children counts as False
        item = next((i for i in items if "cover-image" in (i.get("properties") or "")
                     or i.get("id") == cover_id), None)
        cover = None
        if item is not None and (item.get("media-type") or "").startswith("image/"):
            href = os.path.normpath(os.path.join(os.path.dirname(opf), item.get("href"))).replace("\\", "/")
            cover = z.read(href.replace("%20", " "))
        return text("title"), text("creator"), cover


def cbz_cover(path):
    with zipfile.ZipFile(path) as z:
        pics = sorted(n for n in z.namelist() if Path(n).suffix.lower() in IMAGES)
        return z.read(pics[0]) if pics else None


def calibre_meta(path, tmp):
    """Title, author, cover for any format, when calibre is installed."""
    if not shutil.which("ebook-meta"):
        return "", "", None
    cov = Path(tmp) / "cover.jpg"
    out = subprocess.run(["ebook-meta", str(path), f"--get-cover={cov}"], capture_output=True, text=True).stdout
    field = lambda name: (re.search(rf"^{name}\s*:\s*(.+)$", out, re.M) or [None, ""])[1].strip()
    author = re.sub(r"\s*\[.*\]$", "", field("Author\\(s\\)"))
    return field("Title"), author, cov.read_bytes() if cov.is_file() else None


def small_jpeg(data):
    from PIL import Image
    im = Image.open(io.BytesIO(data)).convert("RGB")
    im.thumbnail((600, 900))
    out = io.BytesIO()
    im.save(out, "JPEG", quality=85)
    return out.getvalue()


def from_name(stem):
    """'Author - Title' file names fill in what the book itself does not say."""
    if " - " in stem:
        a, t = stem.split(" - ", 1)
        return t.strip(), a.strip()
    return stem.replace("_", " ").strip(), ""


def main():
    BOOKS.mkdir(parents=True, exist_ok=True)
    key = hashlib.pbkdf2_hmac("sha256", passphrase().encode(), b"inkwell-library", ITER)   # fixed salt: one library
    data = HERE / "data"
    shutil.rmtree(data, ignore_errors=True)
    data.mkdir()
    total = 0

    def put(blob):
        nonlocal total
        sealed = seal(key, blob)
        name = hmac.new(key, b"f" + blob, hashlib.sha256).hexdigest()[:24]
        (data / name).write_bytes(sealed)
        total += len(sealed)
        return name

    old = {}
    prev = APP / "added.json"   # first-seen dates, so "Recently added" stays right
    if prev.is_file():
        old = json.loads(prev.read_text())
    files = sorted(p for p in BOOKS.rglob("*") if p.is_file() and not p.name.startswith(".")
                   and p.suffix.lower() not in IMAGES and p.suffix.lower() != DESC)
    need_calibre = [p for p in files if p.suffix.lower() not in NATIVE]
    if need_calibre and not shutil.which("ebook-convert"):
        sys.exit("These books need calibre to convert them (sudo apt install calibre): "
                 + ", ".join(p.name for p in need_calibre))
    books, ids, added = [], set(), {}
    for p in files:
        rel = p.relative_to(BOOKS).with_suffix("").as_posix()
        bid = rel if rel not in ids else rel + p.suffix.lower()   # Dune.epub and Dune.pdf both present
        ids.add(bid)
        print("book:", p.name, flush=True)
        with tempfile.TemporaryDirectory() as tmp:
            src, ext = p, p.suffix.lower()
            if ext not in NATIVE:
                src, ext = Path(tmp) / "book.epub", ".epub"
                r = subprocess.run(["ebook-convert", str(p), str(src)], capture_output=True, text=True)
                if r.returncode or not src.is_file():
                    sys.exit(f"calibre could not convert {p.name}: {r.stdout[-500:]}{r.stderr[-500:]}")
            title = author = ""
            cover = None
            try:
                if ext == ".epub":
                    title, author, cover = epub_meta(src)
                elif ext == ".cbz":
                    cover = cbz_cover(src)
            except Exception as e:
                print("  could not read metadata:", e)
            if not (title and cover):
                t, a, c = calibre_meta(src, tmp)
                title, author, cover = title or t, author or a, cover or c
            side = next((q for q in p.parent.glob(p.stem + ".*") if q.suffix.lower() in IMAGES), None)
            if side:
                cover = side.read_bytes()   # your own cover image always wins
            dfile = p.with_suffix(DESC)
            desc = dfile.read_text(encoding="utf-8").strip() if dfile.is_file() else ""
            t, a = from_name(p.stem)
            title, author = title or t, author or a
            cover_name = None
            if cover:
                try:
                    cover_name = put(small_jpeg(cover))
                except Exception as e:
                    print("  bad cover image:", e)
            chunks = []
            with open(src, "rb") as f:
                while blob := f.read(CHUNK):
                    chunks.append([put(blob), len(blob)])
            added[bid] = old.get(bid) or int(time.time())
            books.append({"id": bid, "f": hashlib.sha1(bid.encode()).hexdigest()[:16] + ext, "title": title,
                          "author": author, "ext": ext, "size": sum(c[1] for c in chunks), "added": added[bid],
                          "cover": cover_name, "chunks": chunks, "desc": desc})
        if total > MAX_SITE:
            sys.exit(f"the library is over {MAX_SITE >> 20} MB, which is more than GitHub Pages allows. Remove some books.")
    prev.write_text(json.dumps(added, indent=1))
    catalog = json.dumps({"v": 1, "books": books}, ensure_ascii=False).encode()
    (HERE / "catalog.bin").write_bytes(seal(key, catalog))
    (HERE / ".nojekyll").write_text("")

    # service worker: cache every app file, new cache name whenever any of them changes
    skip = {"build.py", "sw.js", "sw.template.js", "catalog.bin", ".nojekyll"}
    app_files = sorted(q.relative_to(HERE).as_posix() for q in HERE.rglob("*")
                       if q.is_file() and q.relative_to(HERE).parts[0] != "data" and q.name not in skip
                       and "__pycache__" not in q.parts)
    h = hashlib.sha256()
    for name in app_files:
        h.update(name.encode() + (HERE / name).read_bytes())
    sw = (HERE / "sw.template.js").read_text()
    sw = sw.replace("__VERSION__", h.hexdigest()[:12]).replace("__FILES__", json.dumps(["./", *app_files]))
    (HERE / "sw.js").write_text(sw)
    (HERE / "sw.template.js").unlink()

    link = f"{SITE_URL}#p={passphrase()}"
    (APP / "her-link.txt").write_text(f"{link}\nPassword (if the app asks): {passphrase()}\n")
    print(f"{len(books)} books, {total >> 20} MB encrypted. Her link is in Inkwell/her-link.txt")


if __name__ == "__main__":
    main()
