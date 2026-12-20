"""
One-off content update for the open-source release. Runs against ./website in place.

  * removes the News section (news page, all blog posts, category archives) and images only they used
  * removes the broken Synthesia video embeds
  * rewrites purchase / licence-tier wording (home FAQ, Quick Audit, Sitewide Audit, Deployment)
  * adds a Downloads page and replaces the News menu item with it
  * fixes the Presto Player icon sprite so the video play button shows

Usage: python tools/open_source_update.py            (set S8_REPO_URL to the GitHub repository URL)
"""
import os
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import unquote

from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "website"
REPO_URL = os.environ.get("S8_REPO_URL", "").rstrip("/")
RELEASES_URL = REPO_URL + "/releases/latest" if REPO_URL else "#"

# Pages that are part of the site proper (everything else at top level is blog content).
KEEP = {"application-control", "contact", "deployment", "ism-0843", "ism-1485", "ism-1486", "ism-1488",
        "ism-1489", "ism-1585", "ism-1654", "ism-1657", "ism-1671", "ism-1672", "ism-1870", "office-macros",
        "patch-applications", "patch-operating-systems", "privacy-policy", "quick-audit", "sitewide-audit",
        "terms-of-service-agreement", "user-application-hardening", "media", "wp-content", "wp-includes",
        "downloads"}


def load(p):
    return BeautifulSoup(p.read_text(encoding="utf-8"), "lxml")


def save(p, soup):
    p.write_text(str(soup), encoding="utf-8")


def pages():
    return [p for p in OUT.rglob("index.html") if not p.relative_to(OUT).as_posix().startswith("wp-")]


def prefix_for(p):
    depth = len(p.parent.relative_to(OUT).parts)
    return "../" * depth


# ------------------------------------------------------------------ 1. remove news section
def remove_news():
    removed = 0
    for d in sorted(OUT.iterdir()):
        if not d.is_dir() or d.name in KEEP:
            continue
        idx = d / "index.html"
        is_blog = d.name in ("news", "category") or (
            idx.exists() and re.search(r'<body[^>]*class="[^"]*\bsingle-post\b', idx.read_text(encoding="utf-8")))
        if is_blog:
            shutil.rmtree(d)
            removed += 1
        else:
            print("  kept unexpected folder:", d.name)
    print(f"removed {removed} news/blog folders")


def drop_links_to_missing():
    """Menu items to removed pages are deleted; other links to removed pages are unwrapped."""
    for p in pages():
        soup = load(p)
        changed = False
        for a in soup.find_all("a", href=True):
            h = a["href"]
            if re.match(r"(https?:|//|#|mailto:|tel:|javascript:)", h):
                continue
            t = (p.parent / unquote(h.split("#")[0].split("?")[0])).resolve()
            if t.is_dir():
                t = t / "index.html"
            if t.exists() or not h.split("#")[0]:
                continue
            li = a.find_parent("li")
            if li and "menu-item" in (li.get("class") or []):
                li.decompose()
            else:
                a.unwrap()
            changed = True
        if changed:
            save(p, soup)


# ------------------------------------------------------------------ 2. synthesia
def remove_synthesia():
    n = 0
    for p in pages():
        soup = load(p)
        frames = soup.select('iframe[src*="synthesia"]')
        for f in frames:
            wrap = f.parent
            if wrap.name == "div" and not wrap.get_text(strip=True) and len(wrap.find_all(True)) == 1:
                wrap.decompose()
            else:
                f.decompose()
            n += 1
        if frames:
            save(p, soup)
    print(f"removed {n} Synthesia embeds")


# ------------------------------------------------------------------ 3. wording
HOME_LICENCE = """
<p>SecurE8 is free and open source, released under the MIT License. There is nothing to buy: no licence keys,
subscriptions or device limits, and every feature is available to everyone, from a quick audit of a single
device to automated audits across your entire fleet with the Flight Deck.</p>
<p>Download the latest release from the <a href="downloads/">Downloads page</a>. The source code is published on
GitHub, where you are welcome to report issues, suggest improvements and contribute.</p>
<p>The MIT License lets you use, modify and share the software, provided the copyright and licence notice are
kept. See the <a href="terms-of-service-agreement/">Open Source Licence</a> page for the full terms.</p>
"""


def update_home():
    p = OUT / "index.html"
    soup = load(p)
    for sec in soup.select(".wpb_accordion_section"):
        h = sec.select_one("h3 a")
        if h and "license is for me" in h.get_text().lower():
            h.string = "Which licence does SecurE8 use?"
            h["href"] = "#which-licence-does-secure8-use"
            body = sec.select_one(".wpb_accordion_content .wpb_wrapper")
            body.clear()
            body.append(BeautifulSoup(HOME_LICENCE, "html.parser"))
    save(p, soup)


def update_timeline(slug, obtain_text, share_text=None):
    p = OUT / slug / "index.html"
    soup = load(p)
    pre = prefix_for(p)
    for det in soup.select(".mgt-timeline-details"):
        title = det.select_one(".mgt-timeline-title")
        text = det.select_one(".mgt-timeline-text")
        if not title:
            continue
        name = title.get_text(strip=True)
        row = det.find_parent(class_="mgt-timeline-wrapper")
        if name == "Obtain the software":
            text.clear()
            text.append(BeautifulSoup(obtain_text.format(pre=pre), "html.parser"))
            for a in row.find_all("a", href=True):
                if a.find(class_="mgt-timeline-icon") or a.find(class_="mgt-timeline-title"):
                    a["href"] = pre + "downloads/"
            for i in row.select("i.fa-store"):
                i["class"] = ["fas", "fa-download"]
            for y in row.select(".mgt-timeline-date-year"):
                if y.get_text(strip=True) == "Purchase":
                    y.string = "Download"
        elif share_text and name == "Share the report with stakeholders":
            text.clear()
            text.append(BeautifulSoup(share_text.format(pre=pre), "html.parser"))
            for a in row.find_all("a", href=True):  # these used to point at the shop
                if a.find(class_="mgt-timeline-icon") or a.find(class_="mgt-timeline-title"):
                    a.unwrap()
    # any remaining "Purchase" date labels
    for y in soup.select(".mgt-timeline-date-year"):
        if y.get_text(strip=True) == "Purchase":
            y.string = "Download"
    save(p, soup)


def update_wording():
    update_home()
    update_timeline(
        "quick-audit",
        'Download SecurE8 for free from the <a href="{pre}downloads/">Downloads page</a>. It is open source, so there '
        "is no licence to buy. You can audit one machine to validate its security posture against the Essential Eight "
        "criteria.",
        "You are all done at this point. You may want to consider doing ongoing automated audits across your entire "
        "fleet. The same free download supports sitewide audits and includes the Flight Deck, which lets you view the "
        "security posture of your entire organisation on a single pane of glass. Click "
        '<a href="{pre}sitewide-audit/">here</a> to see a tutorial of how easy it is to deploy and use.')
    update_timeline(
        "sitewide-audit",
        'Download SecurE8 for free from the <a href="{pre}downloads/">Downloads page</a>. Sitewide auditing is '
        "included at no cost, so you can audit all devices and verify the security posture of your network.")
    p = OUT / "deployment" / "index.html"
    soup = load(p)
    for t in soup.find_all(string=re.compile("Only a Sitewide license can be distributed")):
        t.replace_with(t.replace("Only a Sitewide license can be distributed.",
                                 "SecurE8 is open source, so it can be distributed to every device in your "
                                 "organisation at no cost."))
    save(p, soup)


# ------------------------------------------------------------------ 4. downloads page + menu
DOWNLOADS_HTML = """
<h3>SecurE8 is free and open source</h3>
<p>SecurE8 is released under the <a href="../terms-of-service-agreement/">MIT License</a>. Download it, run it on as
many devices as you like, and adapt it to your organisation. There are no licence keys, subscriptions or device
limits.</p>
<p><a class="btn btn-default btn-lg" href="{releases}" target="_blank" rel="noopener">Download the latest release</a></p>
<h3>What you get</h3>
<ul>
<li><strong>SecurE8 Auditor</strong>: the agentless audit engine. Run it on a single device for a quick audit, or deploy
it across your network for sitewide audits.</li>
<li><strong>Flight Deck</strong>: the web-based dashboard that shows the Essential Eight security posture of your whole
organisation on a single pane of glass.</li>
</ul>
<h3>Getting started</h3>
<ul>
<li><a href="../quick-audit/">Quick Audit</a>: audit a single device.</li>
<li><a href="../sitewide-audit/">Sitewide Audit</a>: audit every device in your network.</li>
<li><a href="../deployment/">Deployment via Configuration Manager</a>: distribute SecurE8 across your organisation.</li>
</ul>
<h3>Source code and support</h3>
<p>The source code is published on GitHub{repo_link}. Please report bugs and suggest improvements through GitHub
issues, and do not include audit results or details of your systems in a public issue. Contributions are welcome.</p>
"""


def make_downloads():
    src = OUT / "terms-of-service-agreement" / "index.html"
    dest = OUT / "downloads" / "index.html"
    soup = load(src)
    title = "Downloads | SecurE8 Essential Eight Auditor"
    desc = "Download SecurE8, the free and open-source Essential Eight auditing tool."
    soup.title.string = title
    for el in soup.find_all(attrs={"alt": True}):
        if "Licence" in el["alt"]:
            el["alt"] = title
    for m in soup.find_all("meta"):
        key = m.get("property") or m.get("name") or ""
        if key in ("og:title", "twitter:title"):
            m["content"] = title
        elif key in ("description", "og:description", "twitter:description"):
            m["content"] = desc
        elif key == "og:url":
            m["content"] = "https://secure8audit.com.au/downloads/"
    can = soup.find("link", rel="canonical")
    if can:
        can["href"] = "https://secure8audit.com.au/downloads/"
    soup.select_one(".page-heading h1").string = "Downloads"
    wrap = soup.select_one("article.single-page-content .wpb_text_column .wpb_wrapper")
    wrap.clear()
    repo_link = f' at <a href="{REPO_URL}" target="_blank" rel="noopener">{REPO_URL.replace("https://", "")}</a>' \
        if REPO_URL else ""
    wrap.append(BeautifulSoup(DOWNLOADS_HTML.format(releases=RELEASES_URL, repo_link=repo_link), "html.parser"))
    dest.parent.mkdir(exist_ok=True)
    save(dest, soup)


CURRENT = {"current-menu-item", "current_page_item", "current-menu-ancestor", "current-menu-parent",
           "current_page_parent", "current_page_ancestor"}


def update_menus():
    """Replace the News menu item with Downloads on every page (desktop + mobile menus)."""
    for p in pages():
        soup = load(p)
        pre = prefix_for(p)
        is_dl = p.parent.name == "downloads"
        changed = False
        for a in soup.select(".main-menu ul.nav > li > a, .mobile-menu > li > a"):
            href = a.get("href", "")
            if href.rstrip("/").endswith("news") or a.get_text(strip=True).startswith("News"):
                li = a.parent
                a["href"] = pre + "downloads/"
                desc = a.find(class_="menu-description")
                a.clear()
                a.append("Downloads ")
                if desc:
                    desc.string = "Free"
                    a.append(desc)
                li["class"] = [c for c in li.get("class", []) if c not in CURRENT and not c.startswith("page-item")]
                if is_dl:
                    li["class"] += ["current-menu-item", "current_page_item"]
                changed = True
        if is_dl:  # the page was cloned from the licence page: clear its highlight
            for li in soup.select("li.menu-item"):
                a = li.find("a", href=True)
                if a and "downloads" not in a["href"]:
                    li["class"] = [c for c in li.get("class", []) if c not in CURRENT]
            changed = True
        if changed:
            save(p, soup)


# ------------------------------------------------------------------ 5. video player icons
def fix_player_icons():
    for p in pages():
        html = p.read_text(encoding="utf-8")
        new = re.sub(r'icon-url="[^"]*presto-player/img/sprite\.svg"',
                     f'icon-url="{prefix_for(p)}wp-content/plugins/presto-player/img/modern.svg"', html)
        if new != html:
            p.write_text(new, encoding="utf-8")


# ------------------------------------------------------------------ 6. unused uploads
def remove_unused_uploads():
    refs = set()
    texts = [f for f in OUT.rglob("*") if f.suffix in (".html", ".css", ".js", ".json", ".xml")]
    for f in texts:
        t = f.read_text(encoding="utf-8", errors="ignore")
        for m in re.findall(r"wp-content/uploads/[^\"'\s)<>\\&?#,]+", t.replace("\\/", "/")):
            refs.add(unquote(m))
    removed, freed = 0, 0
    for f in (OUT / "wp-content" / "uploads").rglob("*"):
        if f.is_file():
            rel = f.relative_to(OUT).as_posix()
            if rel not in refs:
                freed += f.stat().st_size
                f.unlink()
                removed += 1
    for d in sorted((OUT / "wp-content" / "uploads").rglob("*"), key=lambda x: -len(x.parts)):
        if d.is_dir() and not any(d.iterdir()):
            d.rmdir()
    print(f"removed {removed} unused upload files ({freed / 1e6:.1f} MB)")


if __name__ == "__main__":
    if not (OUT / "index.html").exists():
        sys.exit("website/ not found")
    remove_news()
    remove_synthesia()
    update_wording()
    make_downloads()
    update_menus()
    drop_links_to_missing()
    fix_player_icons()
    remove_unused_uploads()
    print("done")
