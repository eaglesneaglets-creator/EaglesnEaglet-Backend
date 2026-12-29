from django.apps import AppConfig


class NestsConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'apps.nests'
    verbose_name = 'Nests (Mentor Communities)'

    def ready(self):
        # Mirror ProgramEnrollment status onto NestMembership so community-access
        # code keeps working.
        from . import signals  # noqa: F401

        # Importing here guarantees the NestActivity model is registered at app-ready.
        from . import models_activity  # noqa: F401
        from . import signals_activity  # noqa: F401
