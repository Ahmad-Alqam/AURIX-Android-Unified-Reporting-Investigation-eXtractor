"""Offline AURIX PDF printing with the browser already installed on the machine.

Keep the *identical* AURIX HTML/CSS for HTML and PDF. On Windows this uses
Edge (or Chrome); on other platforms it uses a locally installed Chromium-
compatible browser. No external PDF rendering package or native runtime is
necessary. Report HTML must contain no network-loaded resources.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit


class BrowserPDFError(RuntimeError):
    """Raised if a faithful, offline AURIX PDF cannot be rendered."""


def _find_browser() -> Path | None:
    """Find a local Chromium-based browser, without fetching or installing one."""
    override = os.environ.get('AURIX_BROWSER_PATH', '').strip().strip('"')
    if override:
        candidate = Path(override).expanduser()
        if not candidate.is_file():
            raise BrowserPDFError('AURIX_BROWSER_PATH does not point to an installed browser: ' + override)
        return candidate.resolve()

    if os.name == 'nt':
        base_dirs = [Path(p) for p in (
            os.environ.get('PROGRAMFILES', ''),
            os.environ.get('PROGRAMFILES(X86)', ''),
            os.environ.get('LOCALAPPDATA', ''),
        ) if p]
        relatives = (
            'Microsoft/Edge/Application/msedge.exe',
            'Google/Chrome/Application/chrome.exe',
            'Chromium/Application/chrome.exe',
            'BraveSoftware/Brave-Browser/Application/brave.exe',
        )
        for base in base_dirs:
            for rel in relatives:
                candidate = base / rel
                if candidate.is_file():
                    return candidate.resolve()
    elif sys.platform == 'darwin':
        for name in (
            '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
            '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
            '/Applications/Chromium.app/Contents/MacOS/Chromium',
        ):
            candidate = Path(name)
            if candidate.is_file():
                return candidate

    for cmd in ('msedge', 'msedge.exe', 'microsoft-edge', 'google-chrome',
                'chromium', 'chromium-browser', 'chrome', 'chrome.exe', 'brave'):
        path = shutil.which(cmd)
        if path:
            return Path(path).resolve()
    return None


def _validate_self_contained(html: str) -> None:
    """Disallow active content and network-loaded files in generated reports.

    Link URLs in visible evidence text are fine; embedded remote images/scripts,
    external stylesheets, iframes, and CSS url() fetches are not. This ensures
    that printing does not transmit sensitive forensic evidence to a remote site.
    """
    if re.search(r'<\s*(script|iframe|frame|object|embed|video|audio|source|link|base)\b',
                 html, re.IGNORECASE):
        raise BrowserPDFError('Report HTML contains a disallowed active or external resource element')
    styles = re.findall(r'<style(?:\s+[^>]*)?>(.*?)</style>', html, re.IGNORECASE | re.DOTALL)
    if any(re.search(r'@import\b|\burl\s*\(', style, re.IGNORECASE) for style in styles):
        raise BrowserPDFError('Report CSS references an external resource; offline printing requires embedded styling')
    for match in re.finditer(r'<\s*img\b[^>]*>', html, re.IGNORECASE | re.DOTALL):
        tag = match.group()
        src = re.search(r'\bsrc\s*=\s*([\"\'])(.*?)\1', tag, re.IGNORECASE | re.DOTALL)
        if src is None or not re.fullmatch(r'data:image/(?:png|jpeg);base64,[A-Za-z0-9+/=]+', src.group(2)):
            raise BrowserPDFError('Report contains a non-embedded image; refusing external loading')
    # Second layer behind template autoescaping: no inline event handlers, no scripting URLs in
    # attributes (visible text such as a recorded "javascript:" URL is inert and allowed).
    # Only named local report companion files may be opened from PDF links:
    # there are never any network, arbitrary file, or user-derived URLs.
    if re.search(r'<[^>]*\s(?:on[a-z]+)\s*=', html, re.IGNORECASE):
        raise BrowserPDFError('Report contains inline event-handler attributes and was not rendered')
    if re.search(r'\b(?:href|src|action|formaction|xlink:href)\s*=\s*[\"\']?\s*(?:javascript|vbscript)\s*:',
                 html, re.IGNORECASE):
        raise BrowserPDFError('Report contains scripting URLs and was not rendered')
    local_links = {'AURIX_Collected_Images.html',
                   'AURIX_All_Finding_References.csv',
                   'AURIX_All_Relationships.csv',
                   'AURIX_All_Highlights.csv',
                   'AURIX_Technical_Forensic_Dossier.pdf'}
    for match in re.findall(r'<a\b[^>]*\bhref\s*=\s*(["\'])(.*?)\1', html, re.IGNORECASE | re.DOTALL):
        href = match[1]
        if href.startswith('#'):
            continue
        uri = urlsplit(href)
        if (uri.scheme != 'file' or uri.netloc not in ('', 'localhost') or
                uri.query or uri.fragment or not uri.path.startswith('/') or
                unquote(uri.path).rsplit('/', 1)[-1] not in local_links):
            raise BrowserPDFError('Report contains an unapproved link and was not rendered')
    # Do not allow browser navigation through refresh/meta redirects.
    if re.search(r'<\s*meta\b[^>]*http-equiv\s*=\s*[\"\']?refresh\b', html, re.IGNORECASE):
        raise BrowserPDFError('Report contains an unexpected meta-refresh directive')


def render_pdf_from_html(html_file: Path, pdf_file: Path) -> None:
    """Print the original HTML using a local browser, preserving AURIX CSS."""
    html_file = Path(html_file).resolve(strict=True)
    pdf_file = Path(pdf_file).resolve()
    if html_file == pdf_file:
        raise BrowserPDFError('PDF output cannot replace the source HTML')
    _validate_self_contained(html_file.read_text(encoding='utf-8'))
    browser = _find_browser()
    if browser is None:
        raise BrowserPDFError(
            'Microsoft Edge or another Chromium-based browser was not found. '
            'Windows normally includes Edge. For HTML-only output use --format html. '
            'If Edge is installed in a custom location, set AURIX_BROWSER_PATH.'
        )

    pdf_file.parent.mkdir(parents=True, exist_ok=True)
    pdf_file.unlink(missing_ok=True)
    # A private, disposable profile prevents interference with the investigator's
    # browser and avoids mixing report data into browsing history.
    with tempfile.TemporaryDirectory(
        prefix='aurix-report-print-',
        ignore_cleanup_errors=True,
    ) as profile:
        command = [
            str(browser),
            '--headless=new',
            '--disable-gpu',
            '--disable-background-networking',
            '--disable-component-update',
            '--disable-default-apps',
            '--disable-domain-reliability',
            '--disable-extensions',
            '--disable-sync',
            '--metrics-recording-only',
            '--no-first-run',
            '--no-default-browser-check',
            '--no-pdf-header-footer',
            '--host-resolver-rules=MAP * ~NOTFOUND',
            '--user-data-dir=' + profile,
            '--print-to-pdf=' + str(pdf_file),
        ]
        # Container-only accommodation; Windows normally uses its sandbox.
        if os.name != 'nt' and hasattr(os, 'geteuid') and os.geteuid() == 0:
            command.append('--no-sandbox')
        command.append(html_file.as_uri())
        try:
            proc = subprocess.run(
                command, shell=False, capture_output=True, text=True,
                encoding='utf-8', errors='replace', timeout=240,
                cwd=str(html_file.parent),
            )
        except subprocess.TimeoutExpired as exc:
            pdf_file.unlink(missing_ok=True)
            raise BrowserPDFError('The browser PDF printer timed out. Try --format html.') from exc
        except OSError as exc:
            pdf_file.unlink(missing_ok=True)
            raise BrowserPDFError('Could not start the local PDF browser: ' + str(exc)[:180]) from exc

    if proc.returncode != 0 or not pdf_file.is_file() or pdf_file.stat().st_size < 512:
        pdf_file.unlink(missing_ok=True)
        reason = (proc.stderr or proc.stdout or '').strip()[-500:]
        raise BrowserPDFError('Browser PDF printing failed: ' + reason)
    with pdf_file.open('rb') as stream:
        if stream.read(5) != b'%PDF-':
            pdf_file.unlink(missing_ok=True)
            raise BrowserPDFError('Browser PDF printer returned an invalid PDF file')
