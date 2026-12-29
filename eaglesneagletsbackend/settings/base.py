"""
Django Base Settings for Eagles & Eaglets Platform

This file contains settings common to all environments.
Environment-specific settings are in local.py, production.py, and test.py
"""

from pathlib import Path
from datetime import timedelta
import os

# Build paths inside the project like this: BASE_DIR / 'subdir'.
BASE_DIR = Path(__file__).resolve().parent.parent.parent


# Application definition
DJANGO_APPS = [
    'daphne',  # MUST be before django.contrib.staticfiles — replaces runserver with ASGI server
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
]

THIRD_PARTY_APPS = [
    'channels',
    'rest_framework',
    'rest_framework_simplejwt',
    'rest_framework_simplejwt.token_blacklist',
    'corsheaders',
    'django_filters',
    'drf_spectacular',
    'django_redis',
    'cloudinary_storage',
    'cloudinary',
]

LOCAL_APPS = [
    'apps.users',
    'apps.nests',
    'apps.content',
    'apps.points',
    'apps.chat',
    'apps.store',
    'apps.donations',
    'apps.notifications',
    'apps.analytics',
]

INSTALLED_APPS = DJANGO_APPS + THIRD_PARTY_APPS + LOCAL_APPS


MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',  # Static files
    'core.middleware.security.RateLimitByIPMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'core.middleware.security.SecurityHeadersMiddleware',
    'core.middleware.logging.RequestLoggingMiddleware',
]

ROOT_URLCONF = 'eaglesneagletsbackend.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'eaglesneagletsbackend.wsgi.application'
ASGI_APPLICATION = 'eaglesneagletsbackend.asgi.application'


# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
        'OPTIONS': {'min_length': 10},
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
    {
        'NAME': 'core.validators.PasswordStrengthValidator',
    },
]


# Internationalization
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'Africa/Accra'
USE_I18N = True
USE_TZ = True


# Static files
STATIC_URL = '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STORAGES = {
    "default": {
        "BACKEND": "django.core.files.storage.FileSystemStorage",
    },
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
    },
}

# Media files
MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'


# Default primary key field type
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# Custom User Model
AUTH_USER_MODEL = 'users.User'


# Django REST Framework
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'core.authentication.CookieJWTAuthentication',  # cookie-first, Authorization header fallback
    ],
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
        # Phase 26-01: suspended accounts lose API access live (anonymous passes,
        # so AllowAny endpoints are unaffected).
        'core.permissions.IsNotSuspended',
    ],
    'DEFAULT_FILTER_BACKENDS': [
        'django_filters.rest_framework.DjangoFilterBackend',
        'rest_framework.filters.SearchFilter',
        'rest_framework.filters.OrderingFilter',
    ],
    'DEFAULT_PAGINATION_CLASS': 'core.pagination.StandardResultsSetPagination',
    'DEFAULT_THROTTLE_CLASSES': [
        'rest_framework.throttling.AnonRateThrottle',
        'rest_framework.throttling.UserRateThrottle',
        'core.throttling.BurstRateThrottle',
    ],
    'DEFAULT_THROTTLE_RATES': {
        'anon': '100/hour',
        'user': '1000/hour',
        'burst': '60/minute',
        'login': '5/minute',
        'register': '3/minute',
        'refresh': '20/minute',  # Phase 26-01: cap token-refresh abuse
    },
    'EXCEPTION_HANDLER': 'core.exceptions.handlers.custom_exception_handler',
    'DEFAULT_SCHEMA_CLASS': 'drf_spectacular.openapi.AutoSchema',
    'DEFAULT_RENDERER_CLASSES': [
        'rest_framework.renderers.JSONRenderer',
    ],
    'DEFAULT_PARSER_CLASSES': [
        'rest_framework.parsers.JSONParser',
        'rest_framework.parsers.MultiPartParser',
        'rest_framework.parsers.FormParser',
    ],
    'DEFAULT_VERSIONING_CLASS': 'rest_framework.versioning.URLPathVersioning',
    'DEFAULT_VERSION': 'v1',
    'ALLOWED_VERSIONS': ['v1'],
}


# Simple JWT Settings
SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=15),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=7),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': True,
    'UPDATE_LAST_LOGIN': True,
    'ALGORITHM': 'HS256',
    'AUTH_HEADER_TYPES': ('Bearer',),
    'AUTH_HEADER_NAME': 'HTTP_AUTHORIZATION',
    'USER_ID_FIELD': 'id',
    'USER_ID_CLAIM': 'user_id',
    'AUTH_TOKEN_CLASSES': ('rest_framework_simplejwt.tokens.AccessToken',),
    'TOKEN_TYPE_CLAIM': 'token_type',
    'JTI_CLAIM': 'jti',
    'TOKEN_OBTAIN_SERIALIZER': 'apps.users.serializers.CustomTokenObtainPairSerializer',
}


# DRF Spectacular (OpenAPI/Swagger)
SPECTACULAR_SETTINGS = {
    'TITLE': 'Eagles & Eaglets API',
    'DESCRIPTION': 'Mentorship and capacity-building digital platform API',
    'VERSION': '1.0.0',
    'SERVE_INCLUDE_SCHEMA': False,
    'SERVE_PERMISSIONS': ['core.permissions.IsAdmin'],  # opened up in settings/local.py
    'COMPONENT_SPLIT_REQUEST': True,
    'SCHEMA_PATH_PREFIX': r'/api/v[0-9]',
}


# Session Security
SESSION_COOKIE_AGE = 900  # 15 minutes
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
# Perf audit B3: True forced a session write on every session-bearing request.
# API auth is JWT (CookieJWTAuthentication) — Django sessions only back the
# admin site, where a fixed (non-sliding) 15-min window is acceptable.
SESSION_SAVE_EVERY_REQUEST = False


# Email Configuration
EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'
DEFAULT_FROM_EMAIL = 'noreply@eaglesneaglets.com'


# Cache — Phase 26-01: a working default lives here so any environment or
# management command that loads base settings without a per-env override still
# has caching. local.py / production.py override 'default' with Redis.
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
    }
}

# Retention window for raw EngagementLog rows before the archival task purges
# them (Phase 26-01). Dashboards read aggregates, not raw rows.
ENGAGEMENT_LOG_RETENTION_DAYS = 90


# Celery Configuration (for background tasks)
CELERY_BROKER_CONNECTION_RETRY_ON_STARTUP = True
CELERY_TASK_ALWAYS_EAGER = False
CELERY_TASK_EAGER_PROPAGATES = True
CELERY_TASK_TIME_LIMIT = 300  # 5 minutes
CELERY_TASK_SOFT_TIME_LIMIT = 240  # 4 minutes

# Celery Beat — periodic tasks
from celery.schedules import crontab
# Unpaid store orders are cancelled and restocked after this long.
STORE_UNPAID_ORDER_MINUTES = int(os.environ.get('STORE_UNPAID_ORDER_MINUTES', '120'))

CELERY_BEAT_SCHEDULE = {
    # Clean up expired UserSession rows once a day at 03:00 UTC
    'cleanup-expired-sessions': {
        'task': 'users.cleanup_expired_sessions',
        'schedule': crontab(hour=3, minute=0),
    },
    # Return stock held by orders nobody paid for
    'expire-unpaid-orders': {
        'task': 'apps.store.tasks.expire_unpaid_orders',
        'schedule': crontab(minute='*/15'),
    },
    # Settle donations whose Hubtel callback never arrived
    'settle-open-donations': {
        'task': 'apps.donations.tasks.settle_open_donations',
        'schedule': crontab(minute='*/10'),
    },
    # C8: pg_dump backup — runs daily at 02:00 UTC, keeps last 7 files
    'backup-database': {
        'task': 'users.backup_database',
        'schedule': crontab(hour=2, minute=0),
    },
    # Phase 26-01: purge raw EngagementLog rows past retention, weekly Sun 03:00 UTC
    'archive-engagement-logs': {
        'task': 'analytics.archive_engagement_logs',
        'schedule': crontab(hour=3, minute=0, day_of_week=0),
    },
}


# Hubtel Mobile Money (Ghana) — payment provider for donations
HUBTEL_API_KEY = os.environ.get('HUBTEL_API_KEY', '')
HUBTEL_API_SECRET = os.environ.get('HUBTEL_API_SECRET', '')
HUBTEL_MERCHANT_ID = os.environ.get('HUBTEL_MERCHANT_ID', '')
HUBTEL_POS_SALES_ID = os.environ.get('HUBTEL_POS_SALES_ID', '')
# Hubtel SMS (Programmable Keys — separate credentials from payment keys)
HUBTEL_SMS_CLIENT_ID = os.environ.get('HUBTEL_SMS_CLIENT_ID', '')
HUBTEL_SMS_CLIENT_SECRET = os.environ.get('HUBTEL_SMS_CLIENT_SECRET', '')
HUBTEL_SMS_SENDER_ID = os.environ.get('HUBTEL_SMS_SENDER_ID', 'EaglesNest')

# Public URL of this backend (used for Hubtel callback URLs and media links)
BACKEND_URL = os.environ.get('BACKEND_URL', 'http://localhost:8000')

# S3-compatible media storage (Railway Storage Bucket; RustFS in local Docker).
# Reads explicit S3_* variables first, then the AWS_* names Railway injects
# when a bucket is connected to a service. See core/object_storage.py.
def _env_first(*names, default=''):
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    return default


OBJECT_STORAGE = {
    'BUCKET': _env_first('S3_BUCKET', 'AWS_S3_BUCKET_NAME', 'BUCKET'),
    'ENDPOINT': _env_first('S3_ENDPOINT', 'AWS_ENDPOINT_URL', 'ENDPOINT'),
    'ACCESS_KEY_ID': _env_first('S3_ACCESS_KEY_ID', 'AWS_ACCESS_KEY_ID', 'ACCESS_KEY_ID'),
    'SECRET_ACCESS_KEY': _env_first('S3_SECRET_ACCESS_KEY', 'AWS_SECRET_ACCESS_KEY', 'SECRET_ACCESS_KEY'),
    'REGION': _env_first('S3_REGION', 'AWS_DEFAULT_REGION', 'REGION', default='auto'),
    # 'auto' | 'path' | 'virtual' — local RustFS needs 'path'.
    'ADDRESSING_STYLE': _env_first('S3_ADDRESSING_STYLE', default='auto'),
    # Browser-facing endpoint, only when it differs from ENDPOINT (local Docker).
    'PUBLIC_ENDPOINT': _env_first('S3_PUBLIC_ENDPOINT'),
}

# Where NEW uploads go: 'cloudinary' (default) or 'bucket'. Bucket credentials
# alone do not switch storage, so connecting the bucket and deploying is safe;
# flip this once the dry run looks right. Media links, the backfill command and
# the bucket checks work as soon as credentials exist.
MEDIA_STORAGE = os.environ.get('MEDIA_STORAGE', 'cloudinary').strip().lower()

# Field-level encryption key (Fernet) for sensitive PII at rest (KYC national IDs).
# Generate: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# If unset, EncryptedCharField stores plaintext (acceptable for local dev only).
ENCRYPTION_KEY = os.environ.get('ENCRYPTION_KEY', '')

# Auth-cookie domain (overridden in production.py from AUTH_COOKIE_DOMAIN env).
# None = host-scoped cookie (correct for localhost + single-host deploys).
AUTH_COOKIE_DOMAIN = None

# Mentor application: cooldown window after a REJECTED decision before the
# applicant can re-apply. Withdrawn applications have NO cooldown
# (user-initiated, no admin work wasted). Override per-env via env var.
MENTOR_APPLICATION_REJECT_COOLDOWN_DAYS = int(
    os.environ.get('MENTOR_APPLICATION_REJECT_COOLDOWN_DAYS', '30')
)


# File Upload Settings
FILE_UPLOAD_MAX_MEMORY_SIZE = 5242880  # 5MB
DATA_UPLOAD_MAX_MEMORY_SIZE = 5242880  # 5MB
DATA_UPLOAD_MAX_NUMBER_FIELDS = 1000


# Logging Configuration
# Logging Configuration
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {process:d} {thread:d} {message}',
            'style': '{',
        },
        'simple': {
            'format': '{levelname} {asctime} {module} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'console': {
            'level': 'DEBUG',
            'class': 'logging.StreamHandler',
            'formatter': 'simple',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': 'INFO',
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'INFO',
            'propagate': False,
        },
        # django.request logs every 4xx as WARNING — including the constant
        # background scan traffic (bots probing /bot-connect.js, /css/*, etc.)
        # that every public domain receives. Raise to ERROR so 404/400 noise is
        # suppressed while genuine 500s still surface. Real client errors are
        # already logged explicitly by the views that raise them.
        'django.request': {
            'handlers': ['console'],
            'level': 'ERROR',
            'propagate': False,
        },
        # DisallowedHost (scanners sending bogus Host headers) is logged by
        # django.security.DisallowedHost as ERROR — keep it visible but isolate
        # it so it can be tuned independently if scan volume grows.
        'django.security.DisallowedHost': {
            'handlers': ['console'],
            'level': 'CRITICAL',
            'propagate': False,
        },
        'apps': {
            'handlers': ['console'],
            'level': 'DEBUG',
            'propagate': False,
        },
    },
}


# =============================================================================
# Paystack Payment Gateway (MM-20)
# =============================================================================
# Keys are read from environment variables. Never hardcode these values.
# For local dev: add to Backend/eaglesneagletsbackend/.env
# For production: add to Railway environment variables
#
# PAYSTACK_SECRET_KEY=sk_test_...
# PAYSTACK_PUBLIC_KEY=pk_test_...
# FRONTEND_URL=http://localhost:5173
import os as _os
PAYSTACK_SECRET_KEY = _os.environ.get("PAYSTACK_SECRET_KEY", "")
PAYSTACK_PUBLIC_KEY = _os.environ.get("PAYSTACK_PUBLIC_KEY", "")
FRONTEND_URL = _os.environ.get("FRONTEND_URL", "http://localhost:5173")


# =============================================================================
# Security Configuration
# =============================================================================
# Centralized security thresholds — configurable via environment variables
# without code changes. All values have safe defaults.

SECURITY = {
    # Account lockout after N consecutive failed login attempts
    'MAX_FAILED_LOGIN_ATTEMPTS': int(os.environ.get('MAX_FAILED_LOGIN_ATTEMPTS', 5)),

    # Duration (in minutes) for which an account stays locked after max failures
    'LOCKOUT_DURATION_MINUTES': int(os.environ.get('LOCKOUT_DURATION_MINUTES', 30)),

    # Email verification token validity window (in hours)
    'EMAIL_VERIFICATION_EXPIRY_HOURS': int(os.environ.get('EMAIL_VERIFICATION_EXPIRY_HOURS', 24)),

    # Password reset token validity window (in minutes)
    'PASSWORD_RESET_EXPIRY_MINUTES': int(os.environ.get('PASSWORD_RESET_EXPIRY_MINUTES', 15)),

    # OAuth state nonce validity window (in seconds)
    'OAUTH_STATE_TIMEOUT_SECONDS': int(os.environ.get('OAUTH_STATE_TIMEOUT_SECONDS', 600)),
}

# Non-platform paths (/.env, wp-config probes, etc.) — per-IP cap/minute
PROBE_FLOOD_RATE_LIMIT_PER_MIN = int(os.environ.get('PROBE_FLOOD_RATE_LIMIT_PER_MIN', '30'))
