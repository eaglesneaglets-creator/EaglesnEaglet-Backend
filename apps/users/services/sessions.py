"""Session renewal and revocation helpers."""
from django.core.cache import cache
from rest_framework_simplejwt.exceptions import TokenBackendError, TokenError
from rest_framework_simplejwt.state import token_backend

# How long a token that was just rotated may still be presented.
ROTATION_GRACE_SECONDS = 60


def _successor_key(jti: str) -> str:
    return f"rotated-refresh:{jti}"


def rotate_refresh_token(raw_token: str) -> tuple[str, str]:
    """Exchange a refresh token for a new ``(access, refresh)`` pair.

    Rotation retires the old token at once. Two tabs loading together, or a page
    reloaded before the reply arrived, then present the retired token and would
    sign the person out. For a short while such a request gets the token that
    replaced it, unless the session was revoked in the meantime.
    """
    from rest_framework_simplejwt.serializers import TokenRefreshSerializer
    from rest_framework_simplejwt.tokens import RefreshToken

    try:
        jti = token_backend.decode(raw_token, verify=True)["jti"]  # checks the signature
    except (TokenBackendError, KeyError) as exc:
        raise TokenError("Token is invalid or expired") from exc

    serializer = TokenRefreshSerializer(data={"refresh": raw_token})
    try:
        serializer.is_valid(raise_exception=True)
    except TokenError:
        successor = cache.get(_successor_key(jti))
        if not successor:
            raise
        current = RefreshToken(successor)  # raises TokenError if revoked or rotated again
        return str(current.access_token), successor

    refresh = serializer.validated_data["refresh"]
    cache.set(_successor_key(jti), refresh, ROTATION_GRACE_SECONDS)
    return serializer.validated_data["access"], refresh


def revoke_all_refresh_tokens(user) -> None:
    """Blacklist every outstanding refresh token for ``user``.

    Access tokens are stateless and stay valid until they expire (15 minutes),
    but no existing session can be renewed after this.
    """
    from rest_framework_simplejwt.token_blacklist.models import (
        BlacklistedToken,
        OutstandingToken,
    )

    for token in OutstandingToken.objects.filter(user=user, blacklistedtoken__isnull=True):
        BlacklistedToken.objects.get_or_create(token=token)
