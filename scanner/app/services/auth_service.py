"""
app/services/auth_service.py
Manajemen autentikasi ke website OJS untuk internal scanner.
Menggunakan requests.Session agar cookie OJSID otomatis disertakan di setiap request.
"""

import re
import requests
from app.config import logger
from app.utils.http_client import make_ojs_session, pin_session_cookies


class OJSAuthService:
    """Service untuk login ke OJS dan mengelola sesi terotentikasi."""

    LOGIN_TIMEOUT = 15
    PROBE_TIMEOUT = 10

    def login(self, target_url: str, username: str, password: str) -> requests.Session | None:
        """
        Login ke OJS dan kembalikan Session yang sudah terotentikasi.

        Flow:
        1. GET /login → ambil CSRF token
        2. POST /login/signIn dengan username, password, csrfToken
        3. Verifikasi login berhasil (tidak redirect kembali ke /login)

        Returns:
            requests.Session jika login berhasil, None jika gagal.
        """
        base = target_url.rstrip("/")
        # Session sudah membawa Host header OJS + cookie policy permisif.
        session = make_ojs_session()

        # Step 1: Ambil halaman login untuk CSRF token.
        # allow_redirects=False: OJS membuat URL redirect dari base_url
        # (http://localhost) yang TIDAK reachable dari dalam container scanner —
        # jadi redirect tidak boleh diikuti, cukup diperiksa.
        login_url = f"{base}/index.php/index/login"
        try:
            resp = session.get(login_url, timeout=self.LOGIN_TIMEOUT, allow_redirects=False)
        except requests.RequestException as e:
            logger.error(f"[Auth] Gagal mengakses halaman login: {e}")
            return None

        # OJS yang belum terinstall me-redirect /login ke /index/install
        location = resp.headers.get("Location", "").lower()
        if resp.status_code in (301, 302, 303, 307, 308) and "install" in location:
            logger.error(
                "[Auth] OJS belum terinstall (redirect ke /index/install). "
                "Selesaikan instalasi OJS dan buat akun admin terlebih dahulu."
            )
            return None

        csrf_token = self._extract_csrf_token(resp.text)
        if not csrf_token:
            logger.warning("[Auth] CSRF token tidak ditemukan di halaman login")

        # Step 2: Submit form login (tanpa mengikuti redirect — lihat alasan di atas)
        sign_in_url = f"{base}/index.php/index/login/signIn"
        form_data = {
            "username": username,
            "password": password,
            "remember": "1",
        }
        if csrf_token:
            form_data["csrfToken"] = csrf_token

        try:
            resp = session.post(
                sign_in_url,
                data=form_data,
                timeout=self.LOGIN_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            logger.error(f"[Auth] Gagal POST ke signIn: {e}")
            return None

        # Step 3: Verifikasi login berdasarkan respons signIn.
        # - Sukses  : OJS balas 3xx redirect ke halaman SELAIN /login (mis. dashboard).
        # - Gagal   : OJS balas 200 (form login dirender ulang) atau redirect balik ke /login.
        location = resp.headers.get("Location", "").lower()
        is_redirect = resp.status_code in (301, 302, 303, 307, 308)

        if is_redirect and "login" not in location and "install" not in location:
            # Sematkan cookie sesi sebagai header Cookie eksplisit agar sesi
            # terotentikasi terbawa di semua request modul internal.
            pin_session_cookies(session)
            logger.info(f"[Auth] Login berhasil untuk user '{username}'")
            return session

        logger.warning(f"[Auth] Login gagal untuk user '{username}' — kredensial salah atau diarahkan kembali ke login")
        return None

    def get_role(self, session: requests.Session, target_url: str) -> str:
        """
        Deteksi role user dari session yang aktif.

        Probe ke admin panel — hanya admin yang mendapat 200.
        Returns: "admin" | "editor" | "author" | "unknown"
        """
        base = target_url.rstrip("/")

        # Cek admin access
        try:
            resp = session.get(
                f"{base}/index.php/index/admin",
                timeout=self.PROBE_TIMEOUT,
                allow_redirects=False,
            )
            if resp.status_code == 200:
                return "admin"
        except requests.RequestException:
            pass

        # Cek editor/manager access
        try:
            resp = session.get(
                f"{base}/index.php/index/manageJournal",
                timeout=self.PROBE_TIMEOUT,
                allow_redirects=False,
            )
            if resp.status_code == 200:
                return "editor"
        except requests.RequestException:
            pass

        # Cek author access (submission dashboard)
        try:
            resp = session.get(
                f"{base}/index.php/index/submissions",
                timeout=self.PROBE_TIMEOUT,
                allow_redirects=False,
            )
            if resp.status_code == 200:
                return "author"
        except requests.RequestException:
            pass

        return "unknown"

    def is_valid(self, session: requests.Session, target_url: str) -> bool:
        """Verifikasi apakah session masih aktif (belum expired)."""
        base = target_url.rstrip("/")
        try:
            resp = session.get(
                f"{base}/index.php/index/user/profile",
                timeout=self.PROBE_TIMEOUT,
                allow_redirects=False,
            )
            # Session valid jika tidak di-redirect ke halaman login
            return resp.status_code == 200
        except requests.RequestException:
            return False

    def _extract_csrf_token(self, html: str) -> str | None:
        """Ekstrak CSRF token dari form HTML OJS."""
        patterns = [
            r'<input[^>]+name=["\']csrfToken["\'][^>]+value=["\']([^"\']+)["\']',
            r'<input[^>]+value=["\']([^"\']+)["\'][^>]+name=["\']csrfToken["\']',
            r'"csrfToken"\s*:\s*"([^"]+)"',
        ]
        for pattern in patterns:
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                return match.group(1)
        return None
