"""
app/utils/http_client.py
Factory requests.Session yang siap berkomunikasi dengan OJS.

Dua masalah khas OJS-di-Docker ditangani di sini:
1. allowed_hosts — OJS menolak request dengan Host selain yang diizinkan
   (default instalasi Docker = localhost). Karena scanner menjangkau OJS via
   nama service 'ojs', Host header di-override lewat OJS_HOST_HEADER.
2. Cookie domain satu-label — OJS menyetel cookie session dengan domain
   satu-kata (mis. 'ojs'/'localhost') yang ditolak http.cookiejar secara
   default. Policy permisif memaksa cookie tetap diterima.
"""

import http.cookiejar
import requests
from app.config import OJS_HOST_HEADER

USER_AGENT = "Mozilla/5.0 (OJS-Security-Scanner/2.0)"


class AcceptAllCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Terima cookie dengan domain satu-label yang biasanya ditolak cookiejar."""

    def set_ok(self, cookie, request):
        return True


def make_ojs_session() -> requests.Session:
    """Buat Session baru dengan Host header OJS dan cookie policy permisif."""
    session = requests.Session()
    session.cookies.set_policy(AcceptAllCookiePolicy())
    session.headers["User-Agent"] = USER_AGENT
    if OJS_HOST_HEADER:
        session.headers["Host"] = OJS_HOST_HEADER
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
