from django.apps import AppConfig


class UsersConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'apps.users'
    verbose_name = 'Users & Authentication'

    def ready(self):
        from . import signals  # noqa: F401
        from . import signals_admin  # noqa: F401
