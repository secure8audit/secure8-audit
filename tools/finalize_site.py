"""
Post-processing after port_site.py:
  * turns the old commercial Terms of Service page into the open-source (MIT) licence page
  * adds .nojekyll, 404.html, robots.txt, sitemap.xml
Usage: python tools/finalize_site.py
"""
import datetime
import re
from pathlib import Path

from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "website"
BASE_URL = "https://secure8audit.com.au"
YEAR = datetime.date.today().year

LICENSE_HTML = f"""
<h3>Open Source Licence</h3>
<p>SecurE8 is now open source. The SecurE8 software and this website are released under the
<strong>MIT License</strong>. You may use, copy, modify, merge, publish, distribute, sublicense and/or sell
copies of the software, free of charge, subject to the conditions below.</p>
<p>The previous commercial licence terms (subscription, sitewide and pilot licences, licence fees,
usage monitoring and licence validation) no longer apply.</p>
<h3>MIT License</h3>
<p>Copyright (c) 2024-{YEAR} SECURE8 PTY LTD (ABN 90 687 167 817)</p>
<p>Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the &ldquo;Software&rdquo;), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:</p>
<p>The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.</p>
<p>THE SOFTWARE IS PROVIDED &ldquo;AS IS&rdquo;, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING
BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.</p>
<h3>Third-party components</h3>
<p>Third-party libraries, fonts and design assets used by the software or this website remain under
their own licences.</p>
"""


PRIVACY_HTML = """
<p><strong>Effective date:</strong> 9 November 2026<br/>
<strong>Company:</strong> SECURE8 PTY LTD (&ldquo;SecurE8&rdquo;, &ldquo;we&rdquo;, &ldquo;our&rdquo;, &ldquo;us&rdquo;)<br/>
<strong>ABN:</strong> 90 687 167 817</p>

<h3>1. Overview</h3>
<p>SecurE8 is free, open-source software released under the MIT License. This website is a static site:
it has no user accounts, logins, shop, comments or contact forms, and it does not use analytics,
advertising or tracking tools.</p>
<p>This policy explains the limited personal information involved when you visit this website, use the
SecurE8 software or contact us, and how we handle it in line with the <em>Privacy Act 1988</em> (Cth) and the
Australian Privacy Principles.</p>

<h3>2. The SecurE8 software</h3>
<p>The SecurE8 software runs entirely within your own environment. It does not send audit results,
compliance findings, configuration or security-state data, device identifiers or usage telemetry to us.
There are no licence keys, licence checks or hardware IDs.</p>
<p>All assessment and audit processing is performed locally, and the reports it produces stay on systems
you control. We never receive or see:</p>
<ul>
<li>configuration or security-state information (for example patch levels, control status or system settings);</li>
<li>audit information, test results or compliance findings;</li>
<li>network details such as IP addresses, hostnames or device identifiers;</li>
<li>files, logs or registry data from your systems; or</li>
<li>any confidential or classified information managed by your organisation.</li>
</ul>

<h3>3. This website</h3>
<ul>
<li>We do not collect personal information through this website. There are no accounts, forms, comments or purchases.</li>
<li>We do not set cookies, and we do not use analytics, advertising or tracking tools.</li>
<li>The website is hosted on GitHub Pages. As the host, GitHub may log technical information such as your
IP address when you visit, for security and to operate its service. We do not receive or have access to
these logs. See the <a href="https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement" target="_blank" rel="noopener">GitHub General Privacy Statement</a>.</li>
</ul>

<h3>4. Third-party content on this website</h3>
<p>Some pages load content directly from third-party providers. When that content loads, your browser
sends the provider your IP address and standard browser information. These providers include:</p>
<ul>
<li>Google Fonts (typefaces used on every page);</li>
<li>Google Maps (the map on the Contact page);</li>
<li>Synthesia (embedded video players on some pages);</li>
<li>DigitalOcean Spaces (images in some news articles); and</li>
<li>cdnjs (Cloudflare) and jsDelivr (code libraries used on some pages).</li>
</ul>
<p>These providers handle that information under their own privacy policies. This website also links to
external websites, which have their own privacy practices.</p>

<h3>5. If you contact us</h3>
<p><strong>Email.</strong> If you email us, we receive your email address, your name and anything else you
choose to include. We use this only to respond to you. We do not add you to marketing lists, and we keep
your correspondence only for as long as we need it, after which we delete it.</p>
<p><strong>GitHub.</strong> Issues, discussions and pull requests on the SecurE8 GitHub repository are public
and are handled by GitHub under its own privacy statement. Please do not post sensitive information, such
as audit results or details of your systems, in a public issue.</p>

<h3>6. Disclosure</h3>
<p>We do not sell, rent or trade personal information. We disclose personal information only where the law
requires it, or to our professional advisers (such as lawyers or accountants) where that is reasonably
necessary.</p>

<h3>7. Overseas recipients</h3>
<p>This website is hosted by GitHub, Inc. in the United States, and the third-party providers listed in
section 4 may process information outside Australia.</p>

<h3>8. Security</h3>
<p>We take reasonable steps to protect any personal information we hold (such as emails you send us) from
misuse, interference, loss and unauthorised access, modification or disclosure.</p>

<h3>9. Access, correction and complaints</h3>
<p>You may ask to access or correct personal information we hold about you by contacting us. If you have a
concern about how we have handled your personal information, please contact us first so we can try to
resolve it. If you are not satisfied with our response, you can complain to the Office of the Australian
Information Commissioner at <a href="https://www.oaic.gov.au" target="_blank" rel="noopener">www.oaic.gov.au</a>.</p>

<h3>10. Changes to this policy</h3>
<p>We may update this policy from time to time. The current version is always published on this page, with
its effective date shown at the top.</p>

<h3>11. Contact us</h3>
<p>SECURE8 PTY LTD<br/>
50 Miller Street, North Sydney NSW 2060<br/>
Email: <a href="mailto:info@secure8audit.com.au">info@secure8audit.com.au</a></p>
"""


def privacy_page():
    f = OUT / "privacy-policy" / "index.html"
    soup = BeautifulSoup(f.read_text(encoding="utf-8"), "lxml")
    wrap = soup.select_one("article.single-page-content .wpb_text_column .wpb_wrapper")
    wrap.clear()
    wrap.append(BeautifulSoup(PRIVACY_HTML, "html.parser"))
    for extra in soup.select("article.single-page-content .wpb_text_column")[1:]:
        extra.decompose()
    new_title = "Privacy Policy | SecurE8 Essential Eight Auditor"
    soup.title.string = new_title
    for el in soup.find_all(attrs={"alt": re.compile("Terms of Service|User Agreement")}):
        el["alt"] = new_title
    for el in soup.find_all(attrs={"title": re.compile("Terms of Service|User Agreement")}):
        el["title"] = new_title
    for m in soup.find_all("meta", attrs={"property": re.compile("^(og|twitter):title$")}):
        m["content"] = new_title
    for m in soup.find_all("meta", attrs={"name": re.compile("^(description|twitter:title)$")}):
        m["content"] = new_title if "title" in m["name"] else \
            "SecurE8 is open source. Its website has no accounts, cookies or tracking, and the software keeps all audit data in your environment."
    for m in soup.find_all("meta", attrs={"property": "og:description"}):
        m["content"] = "SecurE8 is open source. Its website has no accounts, cookies or tracking, and the software keeps all audit data in your environment."
    f.write_text(str(soup), encoding="utf-8")


def license_page():
    f = OUT / "terms-of-service-agreement" / "index.html"
    soup = BeautifulSoup(f.read_text(encoding="utf-8"), "lxml")
    wrap = soup.select_one("article.single-page-content .wpb_text_column .wpb_wrapper")
    wrap.clear()
    wrap.append(BeautifulSoup(LICENSE_HTML, "html.parser"))
    # drop any further text blocks from the old agreement
    for extra in soup.select("article.single-page-content .wpb_text_column")[1:]:
        extra.decompose()
    for t in soup.find_all(string=re.compile(r"Terms of Service( Agreement)?")):
        t.replace_with(re.sub(r"Terms of Service( Agreement)?", "Open Source Licence", t))
    new_title = "Open Source Licence (MIT) | SecurE8 Essential Eight Auditor"
    soup.title.string = new_title
    for el in soup.find_all(attrs={"alt": re.compile("Terms of Service")}):
        el["alt"] = new_title
    for el in soup.find_all(attrs={"title": re.compile("Terms of Service")}):
        el["title"] = new_title
    for m in soup.find_all("meta", attrs={"property": re.compile("^og:title$|^twitter:title$")}):
        m["content"] = new_title
    for m in soup.find_all("meta", attrs={"content": re.compile("Terms of Service|licen", re.I)}):
        m["content"] = "SecurE8 is open source software released under the MIT License."
    f.write_text(str(soup), encoding="utf-8")


def extras():
    (OUT / ".nojekyll").write_text("")
    (OUT / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {BASE_URL}/sitemap.xml\n")
    urls = sorted("/" + p.parent.relative_to(OUT).as_posix() + "/" for p in OUT.rglob("index.html")
                  if not p.relative_to(OUT).as_posix().startswith("wp-"))
    urls = [u.replace("/./", "/") for u in urls]
    body = "".join(f"  <url><loc>{BASE_URL}{u}</loc></url>\n" for u in urls)
    (OUT / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + body + "</urlset>\n")

    # 404 page: reuse the home page shell with absolute asset paths (404.html is served at any depth)
    home = (OUT / "index.html").read_text(encoding="utf-8")
    soup = BeautifulSoup(home, "lxml")
    body_el = soup.find(id="body")
    body_el.clear()
    body_el.append(BeautifulSoup(
        '<div class="container"><div class="content-pad-4x" style="text-align:center">'
        '<h1>Page not found</h1><p>The page you are looking for does not exist or has moved.</p>'
        '<p><a class="btn btn-default btn-lg" href="/">Back to home</a></p></div></div>', "html.parser"))
    html = re.sub(r'(src|href|srcset|data-[a-z-]+)="(?!https?:|//|#|mailto:|/)([^"]+)"',
                  lambda m: f'{m.group(1)}="/{m.group(2).lstrip("./")}"' if not m.group(2).startswith("./")
                  else f'{m.group(1)}="/"', str(soup))
    (OUT / "404.html").write_text(html, encoding="utf-8")


if __name__ == "__main__":
    license_page()
    privacy_page()
    extras()
    print("finalized")
