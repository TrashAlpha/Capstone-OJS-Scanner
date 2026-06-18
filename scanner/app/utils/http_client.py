"""
app/utils/http_client.py
Factory requests.Session yang siap berkomunikasi dengan OJS.

Tiga masalah khas OJS-di-Docker ditangani di sini:
1. allowed_hosts — OJS menolak request dengan Host selain yang diizinkan
   (default instalasi Docker = localhost). Karena scanner menjangkau OJS via
   nama service 'ojs', Host header di-override lewat OJS_HOST_HEADER.
2. Cookie domain satu-label — OJS menyetel cookie session dengan domain
   satu-kata (mis. 'ojs'/'localhost') yang ditolak http.cookiejar secara
   default. Policy permisif memaksa cookie tetap diterima.
3. Redirect ke localhost — OJS menghasilkan redirect URL berdasarkan base_url
   instalasi (mis. http://localhost). Dari dalam container scanner, localhost
   adalah scanner sendiri sehingga redirect gagal. Hook ini menulis ulang
   http://localhost ke http://ojs sebelum requests mengikuti redirect.
"""

import re
import http.cookiejar
import requests
from app.config import OJS_HOST_HEADER, OJS_URL

USER_AGENT = "Mozilla/5.0 (OJS-Security-Scanner/2.0)"

# Pola URL localhost yang muncul di redirect OJS (berbagai port)
_LOCALHOST_RE = re.compile(r'https?://localhost(?::\d+)?(/|$)')


class AcceptAllCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Terima cookie dengan domain satu-label yang biasanya ditolak cookiejar."""

    def set_ok(self, cookie, request):
        return True


def rewrite_localhost_redirect(response, *args, **kwargs):
    """
    Response hook: ganti http://localhost[:port] → OJS_URL di header Location.

    OJS menghasilkan redirect URL dari base_url instalasi yang biasanya
    http://localhost (URL yang digunakan browser). Dari container scanner,
    localhost tidak reachable — hook ini memastikan redirect tetap menuju
    service 'ojs' yang benar.
    """
    if response.status_code in (301, 302, 303, 307, 308):
        location = response.headers.get('Location', '')
        if location and 'localhost' in location:
            new_loc = _LOCALHOST_RE.sub(OJS_URL.rstrip('/') + r'\1', location)
            if new_loc != location:
                response.headers['Location'] = new_loc


def make_ojs_session() -> requests.Session:
    """Buat Session baru dengan Host header OJS, cookie policy permisif, dan redirect hook."""
    session = requests.Session()
    session.cookies.set_policy(AcceptAllCookiePolicy())
    session.headers["User-Agent"] = USER_AGENT
    if OJS_HOST_HEADER:
        session.headers["Host"] = OJS_HOST_HEADER
    session.hooks['response'].append(rewrite_localhost_redirect)
    return session


def pin_session_cookies(session: requests.Session) -> None:
    """
    Salin semua cookie dari jar ke header Cookie eksplisit.

    http.cookiejar menyimpan cookie domain satu-label tapi MENOLAK
    mengirimkannya kembali. Menyematkannya sebagai header memastikan sesi
    terotentikasi terbawa di semua request berikutnya.
    """
    cookie_header = "; ".join(f"{c.name}={c.value}" for c in session.cookies)
    if cookie_header:
        session.headers["Cookie"] = cookie_header
