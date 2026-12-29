"""
Cloudinary Storage Helpers

Provides folder-based upload routing so each file type is stored
in its own Cloudinary folder, keeping the media library organized.

Includes built-in optimization: automatic format selection (f_auto),
quality compression (q_auto), and responsive image transformations.
"""

import cloudinary
import cloudinary.uploader
from cloudinary.exceptions import Error as CloudinaryError
from cloudinary.utils import cloudinary_url
from django.conf import settings
from rest_framework.exceptions import ValidationError as DRFValidationError

from . import object_storage
from .db import release_shared_connection

#: Kept under its historical name; it now routes to the S3 bucket when one is
#: configured. ``upload_media`` is the neutral alias for new code.


# Folder map – mirrors CLOUDINARY_FOLDERS in settings
FOLDER_MAP = {
    'profile_pictures': 'eaglesneaglets/images/profile_pictures',
    'government_ids': 'eaglesneaglets/documents/government_ids',
    'cvs': 'eaglesneaglets/documents/cvs',
    'recommendations': 'eaglesneaglets/documents/recommendations',
    'videos': 'eaglesneaglets/videos',
    'content_images': 'eaglesneaglets/images/content',
    'store_images': 'eaglesneaglets/images/store',
    'misc': 'eaglesneaglets/misc',
}

# Image preset configs for different use cases
IMAGE_PRESETS = {
    'thumbnail': {'width': 150, 'height': 150, 'crop': 'fill', 'gravity': 'face'},
    'avatar': {'width': 200, 'height': 200, 'crop': 'fill', 'gravity': 'face'},
    'profile': {'width': 400, 'height': 400, 'crop': 'fill', 'gravity': 'face'},
    'card': {'width': 600, 'height': 400, 'crop': 'fill'},
    'banner': {'width': 1200, 'height': 400, 'crop': 'fill'},
    'content': {'width': 800, 'crop': 'limit'},
    'store': {'width': 600, 'height': 600, 'crop': 'pad', 'background': 'white'},
}


def get_folder(file_type: str) -> str:
    """Return the Cloudinary folder path for a given file type."""
    folders = getattr(settings, 'CLOUDINARY_FOLDERS', FOLDER_MAP)
    return folders.get(file_type, folders.get('misc', 'eaglesneaglets/misc'))


# ─── Validated upload contexts (audit P1 #9) ────────────────────────────────
# Each "context" maps to an explicit allow-list of MIME types and a size
# ceiling. Callers MUST pass a context name; the generic `upload_to_cloudinary`
# stays for backward compat but new code should go through `upload_validated`.

UPLOAD_CONTEXTS = {
    'content_thumbnail': {
        'folder': 'content_images',
        'max_bytes': 5 * 1024 * 1024,
        'allowed_mime': {'image/jpeg', 'image/png', 'image/webp', 'image/gif'},
    },
    # Mentor-uploaded course materials. Videos pushed to /videos/ folder
    # (Cloudinary auto-routes by resource_type); docs land in /misc/.
    'content_item': {
        'folder': 'videos',
        'max_bytes': 500 * 1024 * 1024,   # 500 MB — videos
        'allowed_mime': {
            'video/mp4', 'video/quicktime', 'video/webm', 'video/x-matroska',
            'application/pdf',
            'application/msword',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'application/vnd.ms-powerpoint',
            'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        },
    },
    'content_document': {
        'folder': 'misc',
        'max_bytes': 50 * 1024 * 1024,
        'allowed_mime': {
            'application/pdf',
            'application/msword',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'application/vnd.ms-powerpoint',
            'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        },
    },
    'assignment_submission': {
        'folder': 'misc',
        'max_bytes': 10 * 1024 * 1024,
        'allowed_mime': {
            'image/jpeg', 'image/png', 'image/webp', 'image/gif',
            'application/pdf',
            'application/msword',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'text/plain',
        },
    },
    'nest_media': {
        'folder': 'misc',
        'max_bytes': 50 * 1024 * 1024,
        'allowed_mime': {
            'image/jpeg', 'image/png', 'image/webp', 'image/gif',
            'video/mp4', 'video/quicktime', 'video/webm',
            'application/pdf', 'text/plain',
            'application/msword',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        },
    },
    'profile_picture': {
        'folder': 'profile_pictures',
        'max_bytes': 5 * 1024 * 1024,
        'allowed_mime': {'image/jpeg', 'image/png', 'image/webp'},
    },
    'government_id': {
        'folder': 'government_ids',
        'max_bytes': 8 * 1024 * 1024,
        'allowed_mime': {'image/jpeg', 'image/png', 'application/pdf'},
    },
    'recommendation_letter': {
        'folder': 'recommendations',
        'max_bytes': 8 * 1024 * 1024,
        'allowed_mime': {'application/pdf'},
    },
    'cv': {
        'folder': 'cvs',
        'max_bytes': 8 * 1024 * 1024,
        'allowed_mime': {
            'application/pdf',
            'application/msword',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        },
    },
}


# MIME → Cloudinary format(s). Used to build the signed ``allowed_formats``
# param so Cloudinary itself rejects disallowed file types on direct uploads.
_MIME_TO_FORMATS = {
    'image/jpeg': ('jpg', 'jpeg'),
    'image/png': ('png',),
    'image/webp': ('webp',),
    'image/gif': ('gif',),
    'video/mp4': ('mp4',),
    'video/quicktime': ('mov',),
    'video/webm': ('webm',),
    'video/x-matroska': ('mkv',),
    'application/pdf': ('pdf',),
    'application/msword': ('doc',),
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document': ('docx',),
    'application/vnd.ms-powerpoint': ('ppt',),
    'application/vnd.openxmlformats-officedocument.presentationml.presentation': ('pptx',),
    'text/plain': ('txt',),
}


def allowed_formats_for(allowed_mime) -> str:
    """Comma-separated Cloudinary ``allowed_formats`` for a set of MIME types."""
    formats = set()
    for mime in allowed_mime:
        try:
            formats.update(_MIME_TO_FORMATS[mime])
        except KeyError as exc:  # keep the map complete — fail loudly in tests
            raise ValueError(f'No Cloudinary format mapping for MIME {mime!r}') from exc
    return ','.join(sorted(formats))


def _matches_declared_file_type(file, mime: str) -> bool:
    """Perform a small magic-byte check for the public generic media route."""
    position = file.tell() if hasattr(file, 'tell') else None
    header = file.read(16)
    if position is not None and hasattr(file, 'seek'):
        file.seek(position)

    checks = {
        'image/jpeg': lambda h: h.startswith(b'\xff\xd8\xff'),
        'image/png': lambda h: h.startswith(b'\x89PNG\r\n\x1a\n'),
        'image/gif': lambda h: h.startswith((b'GIF87a', b'GIF89a')),
        'image/webp': lambda h: h.startswith(b'RIFF') and h[8:12] == b'WEBP',
        'application/pdf': lambda h: h.startswith(b'%PDF-'),
        'video/mp4': lambda h: len(h) >= 12 and h[4:8] == b'ftyp',
        'video/quicktime': lambda h: len(h) >= 12 and h[4:8] == b'ftyp',
        'video/webm': lambda h: h.startswith(b'\x1aE\xdf\xa3'),
        'video/x-matroska': lambda h: h.startswith(b'\x1aE\xdf\xa3'),
        'application/msword': lambda h: h.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'),
        'application/vnd.ms-powerpoint': lambda h: h.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'),
        'application/vnd.openxmlformats-officedocument.presentationml.presentation': (
            lambda h: h.startswith(b'PK\x03\x04')
        ),
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document': (
            lambda h: h.startswith(b'PK\x03\x04')
        ),
        'text/plain': lambda h: b'\x00' not in h,
    }
    check = checks.get(mime)
    return bool(check and check(header))


def upload_validated(file, *, context: str, **kwargs):
    """Upload with MIME + size validation against a registered context.

    Replaces direct ``upload_to_cloudinary(file, file_type='misc')`` calls
    where the caller previously trusted whatever the client sent.

    Raises DRFValidationError on missing file, unknown context, oversize,
    or disallowed MIME.
    """
    if not file:
        raise DRFValidationError({'file': 'A file is required.'})
    if context not in UPLOAD_CONTEXTS:
        raise DRFValidationError({'context': f'Unknown upload context: {context!r}'})

    rules = UPLOAD_CONTEXTS[context]

    size = getattr(file, 'size', None)
    if size is not None and size > rules['max_bytes']:
        mb_max = rules['max_bytes'] // (1024 * 1024)
        raise DRFValidationError({'file': f'File too large. Max {mb_max} MB for this upload.'})

    mime = getattr(file, 'content_type', None)
    if mime and mime not in rules['allowed_mime']:
        raise DRFValidationError({
            'file': (
                f'File type {mime!r} not allowed for this upload. '
                f'Allowed: {", ".join(sorted(rules["allowed_mime"]))}.'
            ),
        })

    if context in ('nest_media', 'content_item', 'content_document') and not _matches_declared_file_type(file, mime):
        raise DRFValidationError({
            'file': 'File contents do not match the declared file type.',
        })

    return upload_to_cloudinary(file, file_type=rules['folder'], **kwargs)


def upload_to_cloudinary(file, file_type: str, **kwargs):
    """
    Upload a file to the correct Cloudinary folder with automatic optimization.

    Args:
        file: The file object (InMemoryUploadedFile or similar).
        file_type: One of the keys in FOLDER_MAP (e.g. 'profile_pictures', 'cvs').
        **kwargs: Extra options passed to cloudinary.uploader.upload.

    Returns:
        dict with 'url', 'secure_url', 'public_id', optimized URLs, and full response.

    When the S3 bucket is configured (settings.OBJECT_STORAGE) the file goes
    there instead and the same dict shape comes back; ``type='authenticated'``
    maps to the bucket's private/ prefix.
    """
    folder = get_folder(file_type)
    release_shared_connection()

    if object_storage.is_enabled():
        try:
            return object_storage.upload(
                file, folder,
                private=kwargs.get('type') == 'authenticated',
                is_image=file_type in ('profile_pictures', 'content_images', 'store_images'),
            )
        except Exception as exc:
            import logging
            logging.getLogger(__name__).error("Bucket upload failed (%s): %s", file_type, exc)
            raise DRFValidationError(
                detail={"file": "Upload service is unreachable right now. Please try again in a moment."}
            ) from exc

    # Determine resource type based on file_type or extension
    resource_type = 'auto'
    filename = str(file).lower()
    
    if file_type in ('profile_pictures', 'content_images', 'store_images'):
        resource_type = 'image'
    elif file_type == 'videos':
        resource_type = 'video'
    elif (
        filename.endswith('.pdf') or
        file_type in ('cvs', 'government_ids', 'recommendations', 'misc') or
        filename.endswith(('.doc', '.docx', '.ppt', '.pptx', '.xls', '.xlsx'))
    ):
        resource_type = 'raw'  # PDFs and documents must be 'raw' for direct public URL access

    upload_options = {
        'folder': folder,
        'resource_type': resource_type,
        'use_filename': True,
        'unique_filename': True,
        # Per-attempt socket timeout. Without this the SDK falls back to
        # urllib3's default (no read timeout), and an SSL EOF mid-upload
        # leaves the request thread hung while urllib3 quietly retries.
        # 30s × 3 internal retries = 90s worst case — bounded.
        'timeout': 30,
    }

    # Apply image-specific optimizations on upload
    if resource_type == 'image':
        upload_options.update({
            'quality': 'auto',          # Automatic quality optimization
            'fetch_format': 'auto',     # Auto-select best format (WebP/AVIF)
            'flags': 'progressive',     # Progressive loading for JPEGs
        })

    upload_options.update(kwargs)

    try:
        result = cloudinary.uploader.upload(file, **upload_options)
    except CloudinaryError as exc:
        import logging
        logging.getLogger(__name__).error("Cloudinary upload error (%s %s): %s", resource_type, file_type, exc)
        raise DRFValidationError(
            detail={"file": "File upload failed. Please check your connection and try again."}
        ) from exc
    except Exception as exc:
        # SSL/network errors bubble up from urllib3 as bare exceptions —
        # NOT as CloudinaryError. Without this catch the request thread
        # holds the connection open for the full retry window and the FE
        # spinner never resolves. Surface a clean 503-equivalent.
        import logging
        logging.getLogger(__name__).error(
            "Cloudinary network failure (%s %s): %s", resource_type, file_type, exc,
        )
        raise DRFValidationError(
            detail={"file": "Upload service is unreachable right now. Please try again in a moment."}
        ) from exc

    public_id = result.get('public_id')

    response = {
        'url': result.get('url'),
        'secure_url': result.get('secure_url'),
        'public_id': public_id,
        'resource_type': result.get('resource_type'),
        'format': result.get('format'),
        'bytes': result.get('bytes'),
        'original_filename': result.get('original_filename'),
        'raw': result,
    }

    # Generate optimized URLs for images
    if resource_type == 'image' and public_id:
        response['optimized_url'] = get_optimized_url(public_id)
        response['thumbnail_url'] = get_optimized_url(public_id, preset='thumbnail')

    # Manual thumbnail upload support
    thumbnail = kwargs.get('thumbnail')
    if thumbnail:
        thumb_result = upload_to_cloudinary(thumbnail, file_type='content_images')
        response['thumbnail_url'] = thumb_result.get('secure_url')

    return response


def get_optimized_url(public_id: str, preset: str = None, **transform_kwargs) -> str:
    """
    Generate an optimized Cloudinary URL for an image.

    Uses f_auto (automatic format) and q_auto (automatic quality) by default.
    Optionally apply a named preset or custom transformations.

    Args:
        public_id: The Cloudinary public_id of the image.
        preset: Optional preset name from IMAGE_PRESETS.
        **transform_kwargs: Additional transformation parameters.

    Returns:
        Optimized secure URL string.
    """
    if public_id and str(public_id).startswith(object_storage.PUBLIC_PREFIX):
        # Bucket objects have no on-the-fly transforms: small presets use the
        # thumbnail written at upload time, everything else the original.
        if preset in ('thumbnail', 'avatar', 'profile'):
            return object_storage.thumbnail_url_for(public_id)
        return object_storage.media_url(public_id)
    transformation = {
        'fetch_format': 'auto',
        'quality': 'auto',
    }

    if preset and preset in IMAGE_PRESETS:
        transformation.update(IMAGE_PRESETS[preset])

    transformation.update(transform_kwargs)

    url, _ = cloudinary_url(
        public_id,
        secure=True,
        transformation=[transformation],
    )
    return url


def get_responsive_urls(public_id: str, widths: list = None) -> dict:
    """
    Generate multiple optimized URLs at different widths for responsive images.

    Useful for srcset in frontend <img> tags.

    Args:
        public_id: The Cloudinary public_id.
        widths: List of pixel widths. Defaults to common breakpoints.

    Returns:
        dict mapping width to optimized URL.
    """
    if widths is None:
        widths = [320, 640, 768, 1024, 1280]

    urls = {}
    for w in widths:
        url, _ = cloudinary_url(
            public_id,
            secure=True,
            transformation=[{
                'width': w,
                'crop': 'limit',
                'fetch_format': 'auto',
                'quality': 'auto',
            }],
        )
        urls[w] = url

    return urls


def get_video_thumbnail(public_id: str, width: int = 600, height: int = 400) -> str:
    """
    Generate a thumbnail image from the middle of a video.
    Returns None for bucket-stored videos (no server-side frame extraction).
    """
    if str(public_id).startswith((object_storage.PUBLIC_PREFIX, object_storage.PRIVATE_PREFIX)):
        return None
    url, _ = cloudinary_url(
        public_id,
        secure=True,
        resource_type="video",
        format="jpg",
        transformation=[{
            'width': width,
            'height': height,
            'crop': 'fill',
            'start_offset': 'auto',
            'quality': 'auto',
        }],
    )
    return url
def get_pdf_thumbnail(public_id: str, width: int = 640, height: int = 800) -> str:
    """
    Generate a thumbnail image from first page of a PDF.
    PDF must be uploaded with resource_type='image' or handled via special transformation.
    Note: Cloudinary handles PDF-to-image if resource_type is 'image' or via specific flags.
    Returns None for bucket-stored PDFs.
    """
    if str(public_id).startswith((object_storage.PUBLIC_PREFIX, object_storage.PRIVATE_PREFIX)):
        return None
    url, _ = cloudinary_url(
        public_id,
        secure=True,
        format='jpg',
        transformation=[{
            'width': width,
            'height': height,
            'crop': 'fill',
            'gravity': 'north',
            'page': 1,
            'quality': 'auto',
        }],
    )
    return url



def delete_from_cloudinary(public_id: str, resource_type: str = 'image'):
    """Delete a file by its public_id (bucket key or Cloudinary id)."""
    if str(public_id).startswith((object_storage.PUBLIC_PREFIX, object_storage.PRIVATE_PREFIX)):
        return object_storage.delete(public_id)
    return cloudinary.uploader.destroy(public_id, resource_type=resource_type)


upload_media = upload_to_cloudinary
