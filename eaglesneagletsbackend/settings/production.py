"""
Django Production Settings

SECURITY HARDENED for production deployment.
Run with: DJANGO_SETTINGS_MODULE=eaglesneagletsbackend.settings.production
"""

from .base import *
from decouple import config, Csv
import dj_database_url
import sentry_sdk
from sentry_sdk.integrations.django import DjangoIntegration
from sentry_sdk.integrations.redis import RedisIntegration
from sentry_sdk.integrations.celery import CeleryIntegration

# SECURITY: Must be set via environment variable
SECRET_KEY = config('SECRET_KEY')

# SECURITY: field-level encryption for KYC national IDs. Fail closed, like
# SECRET_KEY above. base.py defaults this to '' and EncryptedCharField treats an
# empty key as "store plaintext" (correct for local dev) — so without this check
# a production deploy missing the variable boots normally and writes national IDs
# unencrypted, with a log warning as the only symptom. That happened.
#
# After first setting the key, run once:  python manage.py reencrypt_national_ids
# NEVER change or lose the key: data already encrypted with it is unrecoverable.
# core.crypto is deliberately free of django.conf/django.db imports — importing
# core.fields here would pull the ORM in during settings load.
# Every process using these settings (web, celery worker, celery beat, one-off
# manage.py commands, CI checks) must receive ENCRYPTION_KEY.
from core.crypto import require_encryption_key  # noqa: E402
ENCRYPTION_KEY = require_encryption_key(config('ENCRYPTION_KEY', default=''))

DEBUG = False

_allowed_hosts = config('ALLOWED_HOSTS', cast=Csv(), default='')
ALLOWED_HOSTS = [h for h in _allowed_hosts if h] + [
    'healthcheck.railway.app',
    '.up.railway.app',
]
if not any(h for h in ALLOWED_HOSTS if h not in ('healthcheck.railway.app', '.up.railway.app')):
    import warnings
    warnings.warn(
        "ALLOWED_HOSTS env var is not set. Add your Railway backend domain to ALLOWED_HOSTS.",
        RuntimeWarning,
        stacklevel=2,
    )


# =============================================================================
# DATABASE - PostgreSQL with Connection Pooling
# =============================================================================
# Railway (and most PaaS providers) inject DATABASE_URL as a single connection
# string. We parse it first; individual DB_* vars are the fallback for
# environments that configure the connection piece-by-piece.
_database_url = config('DATABASE_URL', default=None)

# Persistent connections must be OFF under ASGI (we serve with Daphne).
# CONN_MAX_AGE assumes the sync-WSGI model of one request per worker at a time;
# under ASGI each concurrent request can land on its own thread, and every
# thread holds its own connection open for the full CONN_MAX_AGE window. With a
# 10-minute window those connections accumulate until Postgres hits
# max_connections and new cursors fail with "Multiple connection attempts
# failed" — which surfaces on the first query of any request (typically JWT
# get_user), not at the real fault site.
#
# 0 = close after each request. Raise this ONLY when a real pooler (pgBouncer)
# sits in front of Postgres; then the pooler, not Django, owns connection reuse.
#
# DB_POOL_MAX > 0 shares that many connections between all requests of this
# process. Without it every request in progress opens its own, and about 100
# at once exhaust Postgres. A request waits up to 30 s for a free connection.
# start.sh turns it on for the web server only: a pool must not be carried into
# the Celery worker's child processes.
_DB_POOL_MAX = config('DB_POOL_MAX', default=0, cast=int)
# Django does not allow persistent connections together with a pool.
_CONN_MAX_AGE = 0 if _DB_POOL_MAX else config('DB_CONN_MAX_AGE', default=0, cast=int)

if _database_url:
    DATABASES = {
        'default': dj_database_url.parse(
            _database_url,
            conn_max_age=_CONN_MAX_AGE,
            conn_health_checks=True,
            ssl_require=True,
        )
    }
    DATABASES['default']['OPTIONS'] = {
        'connect_timeout': 10,
        'options': '-c statement_timeout=30000',
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': config('PGDATABASE', default=config('DB_NAME', default='postgres')),
            'USER': config('PGUSER', default=config('DB_USER', default='postgres')),
            'PASSWORD': config('PGPASSWORD', default=config('DB_PASSWORD', default='')),
            'HOST': config('PGHOST', default=config('DB_HOST', default='localhost')),
            'PORT': config('PGPORT', default=config('DB_PORT', default='5432')),
            'CONN_MAX_AGE': _CONN_MAX_AGE,
            'CONN_HEALTH_CHECKS': True,
            'OPTIONS': {
                'connect_timeout': 10,
                'options': '-c statement_timeout=30000',
            },
        }
    }

if _DB_POOL_MAX:
    DATABASES['default']['OPTIONS']['pool'] = {
        'min_size': min(2, _DB_POOL_MAX),
        'max_size': _DB_POOL_MAX,
        'timeout': 30,
    }

# Database connection pooling with pgBouncer (if using)
# DATABASES['default']['OPTIONS']['options'] = '-c search_path=public'


# =============================================================================
# REDIS CACHE - Production Configuration
# =============================================================================
CACHES = {
    'default': {
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': config('REDIS_URL', default='redis://localhost:6379'),
        'OPTIONS': {
            'CLIENT_CLASS': 'django_redis.client.DefaultClient',
            'SOCKET_CONNECT_TIMEOUT': 5,
            'SOCKET_TIMEOUT': 5,
            'RETRY_ON_TIMEOUT': True,
            'MAX_CONNECTIONS': 50,
            'CONNECTION_POOL_KWARGS': {'max_connections': 50},
        },
        'KEY_PREFIX': 'eaglesneaglets',
    },
    'sessions': {
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': config('REDIS_URL', default='redis://localhost:6379'),
        'OPTIONS': {
            'CLIENT_CLASS': 'django_redis.client.DefaultClient',
            'DB': 1,
        },
        'KEY_PREFIX': 'session',
    },
}

# Use Redis for sessions
SESSION_ENGINE = 'django.contrib.sessions.backends.cache'
SESSION_CACHE_ALIAS = 'sessions'


# =============================================================================
# CHANNEL LAYERS - WebSocket
# =============================================================================
CHANNEL_LAYERS = {
    'default': {
        'BACKEND': 'channels_redis.core.RedisChannelLayer',
        'CONFIG': {
            'hosts': [config('REDIS_URL', default='redis://localhost:6379')],
            'capacity': 1500,
            'expiry': 10,
        },
    },
}


# =============================================================================
# CELERY - Background Tasks
# =============================================================================
CELERY_BROKER_URL = config('REDIS_URL', default='redis://localhost:6379')
CELERY_RESULT_BACKEND = config('REDIS_URL', default='redis://localhost:6379')
CELERY_TASK_ALWAYS_EAGER = False
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_TASK_ACKS_LATE = True
CELERY_TASK_REJECT_ON_WORKER_LOST = True


# =============================================================================
# SECURITY SETTINGS - PRODUCTION HARDENED
# =============================================================================

# HTTPS Settings
SECURE_SSL_REDIRECT = True
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
# Exempt the health check endpoint from SSL redirect so Railway's internal
# health checker (which hits the container directly over HTTP) gets a 200
# instead of a 301, which would cause the healthcheck to fail.
SECURE_REDIRECT_EXEMPT = [r'^api/v1/health/$']

# HSTS (HTTP Strict Transport Security)
SECURE_HSTS_SECONDS = 31536000  # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True

# Cookie Security
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
SESSION_COOKIE_AGE = 900  # 15 minutes

CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
# The supported Vercel/Railway split deployment is cross-site. The CSRF header
# remains mandatory; SameSite=None only allows the matching CSRF cookie to
# accompany that legitimate credentialed request.
CSRF_COOKIE_SAMESITE = 'None'
CSRF_TRUSTED_ORIGINS = config('CSRF_TRUSTED_ORIGINS', cast=Csv(), default='')

# Auth-cookie domain. Set to a leading-dot parent domain (e.g.
# ".eaglesandeaglets.com") so the httpOnly access/refresh cookies are shared
# across the www. (frontend) and api. (backend) subdomains. Leave empty for
# single-host / localhost deploys, where the cookie is host-scoped.
AUTH_COOKIE_DOMAIN = config('AUTH_COOKIE_DOMAIN', default='') or None

# Content Security
SECURE_CONTENT_TYPE_NOSNIFF = True
# SECURE_BROWSER_XSS_FILTER removed — deprecated; CSP in SecurityHeadersMiddleware provides protection
X_FRAME_OPTIONS = 'DENY'

# Referrer Policy
SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'

# Permissions Policy
PERMISSIONS_POLICY = {
    'geolocation': [],
    'microphone': [],
    'camera': [],
}


# =============================================================================
# CORS SETTINGS - Production
# =============================================================================
CORS_ALLOWED_ORIGINS = config('CORS_ALLOWED_ORIGINS', cast=Csv(), default='')
CORS_ALLOW_CREDENTIALS = True
CORS_EXPOSE_HEADERS = ['Content-Disposition']


# =============================================================================
# EMAIL CONFIGURATION
# =============================================================================
EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'
EMAIL_HOST = config('EMAIL_HOST', default='smtp.gmail.com')
EMAIL_PORT = config('EMAIL_PORT', cast=int, default=587)
EMAIL_USE_TLS = config('EMAIL_USE_TLS', cast=bool, default=True)
EMAIL_USE_SSL = config('EMAIL_USE_SSL', cast=bool, default=False)
EMAIL_TIMEOUT = 30
EMAIL_HOST_USER = config('EMAIL_HOST_USER', default='')
EMAIL_HOST_PASSWORD = config('EMAIL_HOST_PASSWORD', default='')
DEFAULT_FROM_EMAIL = config('DEFAULT_FROM_EMAIL', default='noreply@eaglesneaglets.com')
SERVER_EMAIL = config('SERVER_EMAIL', default='errors@eaglesneaglets.com')


# =============================================================================
# STATIC & MEDIA FILES
# =============================================================================
# Static files are ALWAYS served by WhiteNoise from the image (base.py).
#
# Media (user uploads) is handled by core.storage / core.object_storage, NOT
# Django's STORAGES: Cloudinary today, the Railway S3 bucket once
# MEDIA_STORAGE=bucket (see OBJECT_STORAGE in base.py).
#
# There used to be an "if AWS_ACCESS_KEY_ID:" branch here that moved static AND
# media to Amazon S3. Railway injects AWS_ACCESS_KEY_ID when a Storage Bucket is
# connected, which silently activated that branch: static URLs became
# https://None.s3.amazonaws.com/... and the Cloudinary branch below was
# skipped. It was removed on purpose; do not reintroduce it.
CLOUDINARY_API_KEY = config('CLOUDINARY_API_KEY', default='')

if CLOUDINARY_API_KEY:
    CLOUDINARY_STORAGE = {
        'CLOUD_NAME': config('CLOUDINARY_CLOUD_NAME', default=''),
        'API_KEY': CLOUDINARY_API_KEY,
        'API_SECRET': config('CLOUDINARY_API_SECRET', default=''),
    }

    # The Cloudinary SDK reads this dict from Django settings on first use.
    # Do NOT `import cloudinary` here: the SDK reads Django settings while it
    # is being imported, so importing it from inside the settings module is a
    # circular import (fails depending on import order).
    CLOUDINARY = {
        'cloud_name': config('CLOUDINARY_CLOUD_NAME', default=''),
        'api_key': CLOUDINARY_API_KEY,
        'api_secret': config('CLOUDINARY_API_SECRET', default=''),
        'secure': True,
    }

    CLOUDINARY_OPTIMIZATION = {
        'fetch_format': 'auto',
        'quality': 'auto',
        'flags': 'progressive',
    }

    # Django 5.2+ STORAGES dict — replaces deprecated DEFAULT_FILE_STORAGE
    STORAGES = {
        "default": {
            "BACKEND": "cloudinary_storage.storage.MediaCloudinaryStorage",
        },
        "staticfiles": {
            "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
        },
    }

    CLOUDINARY_FOLDERS = {
        'profile_pictures': 'eaglesneaglets/images/profile_pictures',
        'government_ids': 'eaglesneaglets/documents/government_ids',
        'cvs': 'eaglesneaglets/documents/cvs',
        'recommendations': 'eaglesneaglets/documents/recommendations',
        'videos': 'eaglesneaglets/videos',
        'content_images': 'eaglesneaglets/images/content',
        'store_images': 'eaglesneaglets/images/store',
        'misc': 'eaglesneaglets/misc',
    }


# =============================================================================
# ERROR MONITORING - Sentry
# =============================================================================
SENTRY_DSN = config('SENTRY_DSN', default=None)

if SENTRY_DSN:
    sentry_sdk.init(
        dsn=SENTRY_DSN,
        integrations=[
            DjangoIntegration(),
            RedisIntegration(),
            CeleryIntegration(),
        ],
        traces_sample_rate=0.1,
        profiles_sample_rate=0.1,
        send_default_pii=False,
        environment='production',
    )


# =============================================================================
# ADMINS - Error notification
# =============================================================================
ADMINS = [
    ('Admin', config('ADMIN_EMAIL', default='admin@eaglesneaglets.com')),
]
MANAGERS = ADMINS


# =============================================================================
# LOGGING — Production: structured output for Railway log aggregation
# =============================================================================
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {process:d} {message}',
            'style': '{',
        },
    },
    'filters': {
        'require_debug_false': {
            '()': 'django.utils.log.RequireDebugFalse',
        },
    },
    'handlers': {
        'console': {
            'level': 'INFO',
            'class': 'logging.StreamHandler',
            'formatter': 'verbose',
        },
        'mail_admins': {
            'level': 'ERROR',
            'class': 'django.utils.log.AdminEmailHandler',
            'filters': ['require_debug_false'],
        },
    },
    'root': {
        'handlers': ['console'],
        'level': 'INFO',
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'WARNING',
            'propagate': False,
        },
        'django.security': {
            'handlers': ['console', 'mail_admins'],
            'level': 'WARNING',
            'propagate': False,
        },
        # Inherited intent from base.py — must be re-declared here because this
        # module replaces LOGGING wholesale (does not merge with base).
        'django.request': {
            'handlers': ['console'],
            'level': 'ERROR',
            'propagate': False,
        },
        'django.security.DisallowedHost': {
            'handlers': ['console'],
            'level': 'CRITICAL',
            'propagate': False,
        },
        # WARNING (not INFO) by default: RequestLoggingMiddleware emits one
        # 'Request completed' INFO line per request, which on a dashboard mount
        # (~8 parallel calls per user) blew past Railway's 500 logs/sec ingest
        # cap and DROPPED real errors — 13,873 messages lost in one incident.
        # Warnings and errors still ship. Set APP_LOG_LEVEL=INFO temporarily
        # when you need full request tracing.
        'apps': {
            'handlers': ['console'],
            'level': config('APP_LOG_LEVEL', default='WARNING'),
            'propagate': False,
        },
        'celery': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
    },
}


# =============================================================================
# PERFORMANCE OPTIMIZATIONS
# =============================================================================

# Template caching
TEMPLATES[0]['OPTIONS']['loaders'] = [
    ('django.template.loaders.cached.Loader', [
        'django.template.loaders.filesystem.Loader',
        'django.template.loaders.app_directories.Loader',
    ]),
]
del TEMPLATES[0]['APP_DIRS']


# =============================================================================
# PAYSTACK CONFIGURATION
# =============================================================================
PAYSTACK_SECRET_KEY = config('PAYSTACK_SECRET_KEY', default='')
PAYSTACK_PUBLIC_KEY = config('PAYSTACK_PUBLIC_KEY', default='')


# =============================================================================
# GOOGLE OAUTH 2.0 SETTINGS
# =============================================================================
GOOGLE_OAUTH2_CLIENT_ID = config('GOOGLE_OAUTH2_CLIENT_ID', default='')
GOOGLE_OAUTH2_CLIENT_SECRET = config('GOOGLE_OAUTH2_CLIENT_SECRET', default='')
GOOGLE_OAUTH2_REDIRECT_URI = config('GOOGLE_OAUTH2_REDIRECT_URI', default='')


# =============================================================================
# FRONTEND URL - Required for email verification links
# =============================================================================
FRONTEND_URL = config('FRONTEND_URL', default='')


# =============================================================================
# HEALTH CHECK SETTINGS
# =============================================================================
HEALTH_CHECK_TOKEN = config('HEALTH_CHECK_TOKEN', default=None)

# --- Throttle tuning (May 2026 fix) -------------------------------------------
# Default base.py 'user: 1000/hour' is too tight: dashboard mount fires 8
# endpoints, refresh-on-focus + WS-driven invalidations stack quickly, and
# multi-tab use multiplies the bucket. Observed: 2566s cool-off in production
# from normal mentee dashboard usage.
#
# 5000/hour ≈ 80/min, comfortable for any single user's real activity but
# still rejects abusive scripted scrapes. Tune via Railway env if needed.
import os as _os

# CRITICAL for correct per-client throttling behind Railway's proxy.
# DRF's throttles identify anonymous clients via `get_ident()`, which without
# NUM_PROXIES trusts REMOTE_ADDR — behind Railway that is the PROXY's address
# (the 100.64.0.0/10 range seen in access logs), not the visitor's. Every
# anonymous user on the platform therefore shared a single 'anon' bucket, so a
# handful of concurrent visitors could 429 everyone else. With NUM_PROXIES set,
# DRF reads the correct entry from X-Forwarded-For and each client gets its own
# bucket. Matches core.middleware.security.get_client_ip, which already handled
# the proxy correctly for its own rate limiting.
REST_FRAMEWORK['NUM_PROXIES'] = int(_os.environ.get('NUM_PROXIES', '1'))

REST_FRAMEWORK.setdefault('DEFAULT_THROTTLE_RATES', {})
REST_FRAMEWORK['DEFAULT_THROTTLE_RATES'].update({
    'user': _os.environ.get('THROTTLE_USER_RATE', '5000/hour'),
    'anon': _os.environ.get('THROTTLE_ANON_RATE', '300/hour'),
    'burst': _os.environ.get('THROTTLE_BURST_RATE', '180/minute'),
    'login': _os.environ.get('THROTTLE_LOGIN_RATE', '20/minute'),
    'register': _os.environ.get('THROTTLE_REGISTER_RATE', '10/minute'),
})

# RateLimitByIPMiddleware ceiling on /auth/login etc.
SENSITIVE_RATE_LIMIT_PER_MIN = int(_os.environ.get('SENSITIVE_RATE_LIMIT_PER_MIN', '60'))
PROBE_FLOOD_RATE_LIMIT_PER_MIN = int(_os.environ.get('PROBE_FLOOD_RATE_LIMIT_PER_MIN', '30'))
