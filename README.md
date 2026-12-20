# SecurE8 – Essential Eight Auditor

SecurE8 is an automated, agentless auditing tool for the ACSC Essential Eight. It is now open source under the [MIT License](LICENSE).

## Repository layout

| Path | Purpose |
|------|---------|
| `collector/Collector.ps1` | The SecurE8 Collector (PowerShell 5.1). Source of the download on the website. |
| `website/` | Static website (served by GitHub Pages). Plain HTML/CSS/JS, with no backend. **This is the master copy: edit pages here directly.** |
| `tools/port_site.py` | One-off script that migrated the old WordPress site to `website/` (historical). |
| `tools/finalize_site.py` | One-off post-migration step: licence and privacy pages, sitemap, robots.txt, 404 page (historical). |
| `tools/open_source_update.py` | One-off open-source update: removed News, Synthesia videos and purchase wording; added Downloads (historical). |
| `.github/workflows/pages.yml` | Deploys `website/` to GitHub Pages on every push to `main`. |

## Previewing the website locally

```sh
cd website
python -m http.server 8000
# open http://localhost:8000
```

Python's built-in server is slow with this many files. If pages appear unstyled, use any faster static server
(for example `npx http-server website -p 8000`).

## Publishing

1. Push this repository to GitHub.
2. In **Settings → Pages**, set **Source** to **GitHub Actions**.
3. (Optional) For the custom domain, add `secure8audit.com.au` under **Settings → Pages → Custom domain** and point DNS at GitHub Pages
   (A records `185.199.108.153`, `185.199.109.153`, `185.199.110.153`, `185.199.111.153`; `www` CNAME to `<user>.github.io`).

## Releasing the Collector

The download on the website is `website/downloads/SecurE8-Collector-1.80.zip` (`Collector.ps1` + `LICENSE`).

1. Edit `collector/Collector.ps1` and update `$global:SecurE8Version`.
2. Sign it with the SecurE8 code-signing certificate, for example
   `Set-AuthenticodeSignature collector\Collector.ps1 -Certificate $cert -TimestampServer http://timestamp.digicert.com`.
   Unsigned or modified copies still run, but show a warning.
3. Rebuild the ZIP (`Collector.ps1` and `LICENSE` at the top level) and update the link and size on
   `website/downloads/index.html`.
4. Update the Technical Information PDF if needed. The editable Word source is kept out of git in `docs-source/`.

### Known issues

- **Expiry:** the Collector still contains `$global:ExpiryDate = '2027-08-20'` and exits after that date.
- **Usage check:** every run calls `https://secure8audit.com.au/?log_secure8=1` with a hashed computer name and the
  built-in application keys. Both keys are visible to anyone who downloads the script. The website privacy policy
  describes this call.
- **ISM-1485:** the ad-blocking test opens `https://secure8audit.com.au/adblock-test/` and reads the result from a
  WordPress endpoint. Neither exists on the static site, so this check will not report correctly after the move.

## How the site was migrated

The `tools/` scripts record how the WordPress site was converted. **Do not re-run them**: `port_site.py`
re-crawls the old WordPress site and would overwrite every manual edit in `website/`.

The migration deliberately left out the shop, cart, checkout and account pages, author pages, comments,
user information, analytics (including GoDaddy traffic tracking), reCAPTCHA and the contact-form backend.
The open-source update then removed the News section and the Synthesia video embeds.

When the GitHub repository is published, update the **Download the latest release** button on
`website/downloads/index.html` (it currently links to `#`).

## Licence

MIT. See [LICENSE](LICENSE). Third-party libraries and assets bundled in `website/` remain under their own licences.
