"""
Custom Throttling Classes

Rate limiting for API endpoints.
"""

from rest_framework.throttling import SimpleRateThrottle
from rest_framework_simplejwt.state import token_backend


class BurstRateThrottle(SimpleRateThrottle):
    """
    Limits burst requests within a short time window.
    Prevents rapid-fire requests.
    """

    scope = 'burst'

    def get_cache_key(self, request, view):
        if request.user.is_authenticated:
            ident = request.user.pk
        else:
            ident = self.get_ident(request)

        return self.cache_format % {
            'scope': self.scope,
            'ident': ident
        }


class LoginRateThrottle(SimpleRateThrottle):
    """
    Stricter throttling for login attempts.
    Prevents brute force attacks.
    """

    scope = 'login'

    def get_cache_key(self, request, view):
        # Throttle by IP for login attempts
        return self.cache_format % {
            'scope': self.scope,
            'ident': self.get_ident(request)
        }


class RegisterRateThrottle(SimpleRateThrottle):
    """
    Throttling for registration to prevent spam accounts.
    """

    scope = 'register'

    def get_cache_key(self, request, view):
        return self.cache_format % {
            'scope': self.scope,
            'ident': self.get_ident(request)
        }


class RefreshRateThrottle(SimpleRateThrottle):
    """
    Throttling for the JWT token-refresh endpoint (Phase 26-01).

    The refresh endpoint is unauthenticated (it reads the httpOnly refresh
    cookie), so a stolen refresh token could otherwise spin fresh access tokens
    unbounded. Throttle per signed-in user, so people sharing one connection
    (a school, church or office) don't use up each other's allowance on page
    loads. Requests without a genuine token are throttled by IP.
    """

    scope = 'refresh'

    def get_cache_key(self, request, view):
        raw = request.COOKIES.get('refresh_token') or request.data.get('refresh')
        try:
            ident = f"user-{token_backend.decode(raw, verify=True)['user_id']}"
        except Exception:  # missing, forged or expired
            ident = self.get_ident(request)
        return self.cache_format % {'scope': self.scope, 'ident': ident}


class PasswordResetThrottle(SimpleRateThrottle):
    """
    Throttling for password reset requests.
    Prevents email bombing.
    """

    scope = 'password_reset'
    rate = '3/hour'

    def get_cache_key(self, request, view):
        # Throttle by email if provided, else by IP
        email = request.data.get('email', '')
        if email:
            return self.cache_format % {
                'scope': self.scope,
                'ident': email.lower()
            }
        return self.cache_format % {
            'scope': self.scope,
            'ident': self.get_ident(request)
        }


class FileUploadThrottle(SimpleRateThrottle):
    """
    Throttling for file uploads to prevent abuse.
    """

    scope = 'file_upload'
    rate = '20/hour'

    def get_cache_key(self, request, view):
        if request.user.is_authenticated:
            return self.cache_format % {
                'scope': self.scope,
                'ident': request.user.pk
            }
        return None  # Only throttle authenticated users
