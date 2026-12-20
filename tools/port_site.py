"""
One-off migration: WordPress (secure8audit.com.au) -> static site for GitHub Pages.

What it does
  * crawls the public site (sitemaps + internal links)
  * skips shop / cart / checkout / account / author / test pages
  * strips WordPress-only features: comments, author info, login/user links,
    feeds, REST/oEmbed links, analytics, reCAPTCHA, WooCommerce, contact-form backend
  * downloads the CSS/JS/images/fonts actually used and rewrites every link
    to a relative path, so the site works on <user>.github.io/<repo> or a custom domain
  * bakes Essential Grid "load more" items into the page (no admin-ajax needed)

Usage:  python tools/port_site.py <cache_dir>
Output: ./website
"""
import json
import os
import re
import sys
import threading
import urllib.parse as up
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests
from bs4 import BeautifulSoup, Comment

SITE = "https://secure8audit.com.au"
HOST_RE = r"(?:https?:)?//(?:www\.)?secure8audit\.com\.au"
ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "website"
CACHE = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / ".cache")
UA = {"User-Agent": "Mozilla/5.0 (static-site-migration)"}

# Where links to the old shop / purchase pages should now point.
DOWNLOAD_URL = os.environ.get("S8_DOWNLOAD_URL", "")  # e.g. https://github.com/<org>/<repo>

# Page paths that must never be ported.
EXCLUDE = [
    r"^/shop", r"^/cart", r"^/checkout", r"^/my-account", r"^/product", r"^/product-category",
    r"^/product-tag", r"^/author/", r"^/wp-admin", r"^/wp-login", r"^/wp-json", r"^/xmlrpc",
    r"/feed/?$", r"^/comments/", r"^/darko/", r"^/questionare/", r"^/adblock-test/",
    r"^/news-oldpage/", r"^/newsinfo/", r"^/privacy/$", r"^/wishlist", r"^/refund",
    r"^/lost-password", r"^/register", r"/trackback/?$", r"^/embed", r"/embed/?$",
]
ALIASES = {"/privacy/": "/privacy-policy/", "/news-oldpage/": "/news/", "/newsinfo/": "/news/"}
SHOP_RE = re.compile(r"^/(shop|cart|checkout|my-account|product|product-category)(/|$)")

# Scripts (by src) and inline scripts (by content) that need a backend or track users.
DROP_SCRIPT_SRC = [
    "analyticswp", "googletagmanager", "google-analytics", "recaptcha", "contact-form-7",
    "woocommerce", "comment-reply", "sourcebuster", "order-attribution", "js-cookie",
    "blockui", "post-like", "wp-ajax-query-shortcode", "wsimg.com",
]
DROP_SCRIPT_TEXT = [
    "analyticswp", "gtag(", "dataLayer", "grecaptcha", "wpcf7", "woocommerce", "wc_add_to_cart",
    "wc_order_attribution", "sbjs", "wc_cart_fragments", "ajax_var", "wpaq",
    "_trfq", "_trfd", "wsimg.com",  # GoDaddy hosting traffic tracking (also leaks server/account details)
]

session = requests.Session()
session.headers.update(UA)
lock = threading.Lock()


def log(*a):
    with lock:
        print(*a, flush=True)


# ------------------------------------------------------------------ fetching
def cache_file(key):
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", key).strip("_") or "root"
    return CACHE / "html" / (safe[:180] + ".html")


def fetch_page(path):
    f = cache_file(path)
    if f.exists():
        return f.read_text(encoding="utf-8")
    r = session.get(SITE + path, timeout=60)
    if r.status_code != 200 or "text/html" not in r.headers.get("content-type", ""):
        return None
    # Do not follow redirects to an excluded page (e.g. /shop -> /)
    final = up.urlparse(r.url).path or "/"
    if final != path:
        log("  redirect", path, "->", final)
        return None
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(r.text, encoding="utf-8")
    return r.text


def is_excluded(path):
    return any(re.search(p, path) for p in EXCLUDE)


def norm_path(href):
    """Return a site path for an internal *page* link, or None."""
    if not href:
        return None
    href = href.strip()
    u = up.urlparse(up.urljoin(SITE + "/", href))
    if u.netloc not in ("secure8audit.com.au", "www.secure8audit.com.au"):
        return None
    if u.query:
        return None
    p = up.unquote(u.path) or "/"
    if re.search(r"\.[a-z0-9]{2,5}$", p, re.I):  # a file, not a page
        return None
    if p.startswith(("/wp-content", "/wp-includes")):
        return None
    if not p.endswith("/"):
        p += "/"
    return p


def sitemap_paths():
    paths = set()
    idx = session.get(SITE + "/sitemap_index.xml", timeout=60).text
    for sm in re.findall(r"<loc>([^<]+)</loc>", idx):
        if "author-sitemap" in sm:
            continue
        for loc in re.findall(r"<loc>([^<]+)</loc>", session.get(sm, timeout=60).text):
            p = norm_path(loc)
            if p:
                paths.add(p)
    return paths


def crawl():
    seen, todo, pages = set(), set(sitemap_paths()) | {"/"}, {}
    while todo:
        batch = [p for p in todo if p not in seen and not is_excluded(p)]
        seen |= todo
        todo = set()
        with ThreadPoolExecutor(8) as ex:
            for p, html in zip(batch, ex.map(fetch_page, batch)):
                if html is None:
                    continue
                pages[p] = html
                for href in re.findall(r'href=["\']([^"\']+)["\']', html):
                    q = norm_path(href)
                    if q and q not in seen:
                        todo.add(q)
        log(f"crawled {len(pages)} pages, {len(todo)} new links")
    return pages


# ------------------------------------------------------------------ essential grid
def bake_grid_items(html, path):
    """Fetch Essential Grid 'load more' items once so they can be served as static JSON."""
    for m in re.finditer(r'jQuery\("#(esg-grid-(\d+)-\d+)"\)\.tpessential\(\{', html):
        dom_id, grid_id = m.group(1), m.group(2)
        start = html.find("loadMoreItems:[", m.end())
        if start < 0:
            continue
        i, depth = start + len("loadMoreItems:"), 0
        for j in range(i, len(html)):
            depth += {"[": 1, "]": -1}.get(html[j], 0)
            if depth == 0:
                break
        items_src = html[i:j + 1]
        ids = re.findall(r"\[(\d+),\s*\[", items_src)
        token = re.search(r'loadMoreAjaxToken:"([^"]+)"', html[m.end():]).group(1)
        if not ids:
            continue
        cache = CACHE / f"grid_{grid_id}.html"
        if cache.exists():
            extra = cache.read_text(encoding="utf-8")
        else:
            extra = ""
            for k in range(0, len(ids), 40):
                data = [("action", "Essential_Grid_Front_request_ajax"), ("client_action", "load_more_items"),
                        ("token", token), ("gridid", grid_id)] + [("data[]", x) for x in ids[k:k + 40]]
                r = session.post(SITE + "/wp-admin/admin-ajax.php", data=data, timeout=120).json()
                extra += r["data"] if r.get("success") else ""
            cache.write_text(extra, encoding="utf-8")
        frag = BeautifulSoup(extra, "html.parser")
        items = {}
        for li in frag.find_all("li", recursive=False):
            m2 = re.search(r"eg-post-id-(\d+)", " ".join(li.get("class") or []))
            if m2:
                items[m2.group(1)] = str(li)
        GRIDS[(path, grid_id)] = items
        log(f"  grid {grid_id} on {path}: {len(items)} load-more items saved as static JSON")
    return html


# Replaces the admin-ajax "load more" call with a static JSON lookup (esg-grid-<id>.json next to the page).
GRID_SHIM = """<script>
(function w(){if(!window.jQuery)return setTimeout(w,20);var $=jQuery,orig=$.ajax,cache={};
$.ajax=function(o){var d=o&&o.data;if(d&&d.client_action==="load_more_items"){var url="esg-grid-"+d.gridid+".json",dfd=$.Deferred();
(cache[url]=cache[url]||$.getJSON(url)).then(function(items){var r={success:true,message:"",data:[].concat(d.data||[]).map(function(id){return items[id]||""}).join("")};
if(o.success)o.success(r);dfd.resolve(r);},function(){if(o.error)o.error();dfd.reject();});return dfd.promise();}
return orig.apply(this,arguments);};})();
</script>"""
GRIDS = {}


# ------------------------------------------------------------------ sanitising
CONTACT_HTML = """
<div class="s8-contact-static">
  <p>This site is static and has no contact form. Email us and we will get back to you.</p>
  <p><a class="btn btn-default btn-lg" href="mailto:info@secure8audit.com.au">info@secure8audit.com.au</a></p>
</div>
"""


def sanitize(html, path):
    soup = BeautifulSoup(html, "lxml")

    for c in soup.find_all(string=lambda t: isinstance(t, Comment)):
        c.extract()

    head = soup.head
    for l in head.find_all("link"):
        rel = " ".join(l.get("rel") or [])
        href = l.get("href") or ""
        if re.search(r"alternate|EditURI|pingback|shortlink|api\.w\.org|profile|wlwmanifest|preconnect|dns-prefetch", rel) \
                or re.search(r"wp-json|oembed|xmlrpc|/feed/|gmpg\.org", href):
            l.decompose()
    for m in head.find_all("meta"):
        n = (m.get("name") or m.get("property") or "").lower()
        if n in ("generator", "author", "article:author", "article:publisher") or n.startswith("twitter:label") \
                or n.startswith("twitter:data"):
            m.decompose()

    for s in soup.find_all("script"):
        src = (s.get("src") or "").lower()
        txt = s.string or ""
        if s.get("type") == "application/ld+json":  # Yoast schema includes author/person data
            s.decompose()
        elif src and any(k in src for k in DROP_SCRIPT_SRC):
            s.decompose()
        elif not src and any(k in txt for k in DROP_SCRIPT_TEXT):
            s.decompose()
    for st in soup.find_all(["link", "style"]):
        href = (st.get("href") or "").lower()
        if any(k in href for k in ("woocommerce", "contact-form-7", "analyticswp", "wp-ajax-query")):
            st.decompose()
    for n in soup.find_all("noscript"):
        if "woocommerce" in str(n) or "googletagmanager" in str(n):
            n.decompose()

    # comments, author info, user/account/cart UI
    for sel in ["#comments", "#respond", ".comments-area", ".comment-respond", ".comment-list",
                "#wpadminbar", ".widget_shopping_cart", ".cart-contents", ".woocommerce-mini-cart",
                ".post-like", ".item-meta .author", ".author-info", ".about-author", ".post-author",
                "form.searchform", ".widget_search", ".widget_recent_comments", ".widget_meta"]:
        for el in soup.select(sel):
            el.decompose()
    for media in soup.select(".item-meta .media, .single-post-meta .media"):
        if media.get_text(" ", strip=True).lower().startswith("author"):
            media.decompose()
    for i in soup.select("i.fa-user"):  # "<i class=fa-user></i> Author Name" bylines
        (i.parent if i.parent and i.parent.name == "span" else i).decompose()
    for t in soup.find_all(string=re.compile("Peter Nesic")):
        t.replace_with(t.replace("Peter Nesic", "the SecurE8 team"))
    for a in soup.find_all("a", href=True):
        if re.search(r"/author/|wp-login|wp-admin|/feed/|/comments/", a["href"]):
            a.replace_with(a.get_text())

    # navigation: drop items pointing at excluded pages
    for li in soup.select("li.menu-item"):
        a = li.find("a", href=True)
        p = norm_path(a["href"]) if a else None
        if p and is_excluded(p):
            li.decompose()

    # contact form 7 -> static mailto
    for f in soup.select("div.wpcf7"):
        f.replace_with(BeautifulSoup(CONTACT_HTML, "html.parser"))

    # SEO tags must keep absolute URLs (protected from relative rewriting)
    for t in soup.select('link[rel="canonical"], meta[property^="og:"], meta[name^="twitter:"]'):
        for attr in ("href", "content"):
            if t.get(attr):
                t[attr] = re.sub(HOST_RE, "@@S8HOST@@", t[attr])

    # body classes that describe WordPress state
    if soup.body and soup.body.get("class"):
        soup.body["class"] = [c for c in soup.body["class"]
                              if not re.match(r"(woocommerce|logged-in|admin-bar)", c)]
    for img in soup.find_all("img", src=re.compile("gravatar")):
        img.decompose()
    return soup


# ------------------------------------------------------------------ assets
asset_ok = {}


def asset_local(path):
    return OUT / up.unquote(path).lstrip("/")


def download_asset(path):
    if path in asset_ok:
        return asset_ok[path]
    asset_ok[path] = None
    dest = asset_local(path)
    if not dest.exists():
        try:
            r = session.get(SITE + up.quote(up.unquote(path)), timeout=120)
            ok = r.status_code == 200 and "text/html" not in r.headers.get("content-type", "")
        except requests.RequestException:
            ok = False
        if not ok:
            log("  missing asset", path)
            return None
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(r.content)
    asset_ok[path] = True
    if dest.suffix == ".css":
        process_css(path)
    return True


def process_css(path):
    dest = asset_local(path)
    css = dest.read_text(encoding="utf-8", errors="replace")
    base = SITE + path

    def fix(m):
        raw = m.group(2).strip()
        if raw.startswith("data:") or raw.startswith("#"):
            return m.group(0)
        u = up.urlparse(up.urljoin(base, raw))
        if u.netloc not in ("secure8audit.com.au", "www.secure8audit.com.au"):
            return m.group(0)
        if download_asset(u.path):
            rel = os.path.relpath(asset_local(u.path), dest.parent).replace(os.sep, "/")
            tail = ("?" + u.query if u.query else "") + ("#" + u.fragment if u.fragment else "")
            return f"{m.group(1)}{rel}{tail}{m.group(3)}"
        return m.group(0)

    new = re.sub(r"""(url\(\s*['"]?)([^'")]+)(['"]?\s*\))""", fix, css)
    new = re.sub(r"""(@import\s+['"])([^'"]+)(['"])""", fix, new)
    if new != css:
        dest.write_text(new, encoding="utf-8")


ASSET_IN_HTML = re.compile(HOST_RE.replace("/", r"\\?/") + r"(\\?/wp-(?:content|includes)(?:\\?/[^\"'\s)<>\\&?#]*)+)")


def collect_assets(html):
    return {m.replace("\\/", "/") for m in ASSET_IN_HTML.findall(html)}


# ------------------------------------------------------------------ link rewriting
def rewrite(html, page_path, pages):
    depth = len([s for s in page_path.split("/") if s])
    prefix = "../" * depth

    def target(path):
        path = up.unquote(path) or "/"
        if path.startswith(("/wp-content", "/wp-includes")):
            return prefix + path.lstrip("/") if asset_ok.get(path) or path.endswith("/") else None
        p = path if path.endswith("/") else path + "/"
        if SHOP_RE.match(p):
            return DOWNLOAD_URL or (prefix or "./")
        p = ALIASES.get(p, p)
        if p in pages:
            return (prefix + p.lstrip("/")) or "./"
        if not re.search(r"\.[a-z0-9]{2,5}$", p.rstrip("/"), re.I) and not p.startswith("/wp-"):
            return prefix or "./"  # link to a page that was not ported -> home
        return None

    def sub_plain(m):
        t = target(m.group(1))
        if t is None:
            return m.group(0) if not m.group(1).startswith("/wp-admin") else "#"
        return t

    def sub_escaped(m):
        t = target(m.group(1).replace("\\/", "/"))
        if t is None:
            return m.group(0)
        return t.replace("/", "\\/")

    # presto player config: no REST API / login state on a static site
    html = re.sub(r'"root":"[^"]*wp-json\\?/"', '"root":""', html)
    html = re.sub(r'"(nonce|logged_in|isAdmin)":"[^"]*"', r'"\1":""', html)
    html = re.sub(HOST_RE.replace("/", r"\\/") + r"((?:\\/[^\"'\s)<>\\&?#]*)+)/?", sub_escaped, html)
    html = re.sub(HOST_RE + r"(/[^\"'\s)<>\\&?#]*)?(?:\?(?:(?!&quot;)[^\"'\s)<>#])*)?", lambda m: sub_plain(m) if m.group(1) else (prefix or "./"), html)
    return html


def main():
    CACHE.mkdir(parents=True, exist_ok=True)
    pages = crawl()
    log(f"{len(pages)} pages to port")

    # fetch grid load-more items before collecting assets so their images are included
    for p in list(pages):
        if "loadMoreItems:[" in pages[p] and "loadMoreItems:[]" not in pages[p]:
            pages[p] = bake_grid_items(pages[p], p)

    assets = set()
    for h in pages.values():
        assets |= collect_assets(h)
    for items in GRIDS.values():
        for h in items.values():
            assets |= collect_assets(h)
    log(f"{len(assets)} assets referenced")
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(download_asset, sorted(assets)))

    for p, html in pages.items():
        soup = sanitize(html, p)
        for tag, attr in (("script", "src"), ("link", "href")):
            for t in soup.find_all(tag):
                v = t.get(attr) or ""
                m = re.match(HOST_RE + r"(/wp-(?:content|includes)[^?#]*)", v)
                if m and not asset_ok.get(up.unquote(m.group(1))):
                    t.decompose()
        out = rewrite(str(soup), p, pages).replace("@@S8HOST@@", SITE)
        dest = OUT / p.lstrip("/") / "index.html"
        dest.parent.mkdir(parents=True, exist_ok=True)
        page_grids = {g: items for (gp, g), items in GRIDS.items() if gp == p}
        if page_grids:
            out = out.replace("</body>", GRID_SHIM + "</body>", 1)
            for g, items in page_grids.items():
                data = {k: rewrite(v, p, pages) for k, v in items.items()}
                (dest.parent / f"esg-grid-{g}.json").write_text(json.dumps(data), encoding="utf-8")
        dest.write_text(out, encoding="utf-8")
    (CACHE / "pages.json").write_text(json.dumps(sorted(pages), indent=1))
    log("done")


if __name__ == "__main__":
    main()
