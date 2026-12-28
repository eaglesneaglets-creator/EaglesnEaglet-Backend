"""
Notification Signals

Automatically create notifications when:
- A mentorship request is created (notify Eagle)
- A mentorship request is approved/rejected (notify Eaglet)
- A mentee applies to, joins, leaves or finishes a program
- An assignment is submitted (notify Eagle) or reviewed (notify Eaglet)
- Points are awarded (notify user)
"""

import logging

from django.db.models.signals import post_save
from django.dispatch import receiver

from apps.nests.models import MentorshipRequest
from apps.points.models import PointTransaction

from .models import Notification
from .services import NotificationService

logger = logging.getLogger(__name__)


@receiver(post_save, sender=MentorshipRequest)
def notify_on_mentorship_request(sender, instance, created, **kwargs):
    """Notify Eagle when a new mentorship request arrives, or
    notify Eaglet when their request is approved/rejected."""

    if created:
        # New request → notify the Eagle (nest owner)
        eagle = instance.nest.eagle
        NotificationService.create_notification(
            recipient=eagle,
            notification_type="mentorship_request",
            title="New Mentorship Request",
            message=f"{instance.eaglet.first_name} {instance.eaglet.last_name} wants to join your Nest \"{instance.nest.name}\".",
            # FE route: requests queue for this nest (was /nest/{id}/settings → 404)
            action_url=f"/eagle/nests/{instance.nest.id}/requests",
        )
    else:
        # Status changed → notify the Eaglet
        if instance.status == "approved":
            NotificationService.create_notification(
                recipient=instance.eaglet,
                notification_type="mentorship_approved",
                title="Request Approved!",
                message=f"Your request to join \"{instance.nest.name}\" has been approved. Welcome!",
                action_url=f"/eaglet/nest/{instance.nest.id}",  # was /nest/{id} → 404
            )
        elif instance.status == "rejected":
            NotificationService.create_notification(
                recipient=instance.eaglet,
                notification_type="mentorship_rejected",
                title="Request Declined",
                message=f"Your request to join \"{instance.nest.name}\" was not approved.",
                action_url="/eaglet/nest",  # discover tab (was /nests/browse → 404)
            )


@receiver(post_save, sender=PointTransaction)
def notify_on_points_awarded(sender, instance, created, **kwargs):
    """Notify user when they earn points."""
    if not created:
        return

    # Role-aware leaderboard route (was /points → 404).
    leaderboard = (
        "/eagle/leaderboard" if getattr(instance.user, "role", "") == "eagle"
        else "/eaglet/leaderboard"
    )
    NotificationService.create_notification(
        recipient=instance.user,
        notification_type="points_awarded",
        title=f"+{instance.points} Points!",
        message=instance.description or f"You earned {instance.points} points.",
        action_url=leaderboard,
    )


@receiver(post_save, sender="nests.NestPostLike")
def notify_on_post_like(sender, instance, created, **kwargs):
    """Notify a post author when someone likes their post."""
    if not created:
        return
    author = instance.post.author
    if author == instance.user:
        return  # Don't notify yourself
    # FE routes differ by role: /eagle/nests/{id} (plural) vs /eaglet/nest/{id}.
    nest_path = (
        "eagle/nests" if author.role == author.Role.EAGLE else "eaglet/nest"
    )
    NotificationService.create_notification(
        recipient=author,
        notification_type=Notification.NotificationType.POST_LIKE,
        title="Someone liked your post",
        message=f"{instance.user.first_name} liked your post.",
        action_url=f"/{nest_path}/{instance.post.nest_id}",
    )


@receiver(post_save, sender="nests.NestPostComment")
def notify_on_post_comment(sender, instance, created, **kwargs):
    """Notify a post author when someone comments on their post."""
    if not created:
        return
    author = instance.post.author
    if author == instance.author:
        return  # Don't notify yourself
    # FE routes differ by role: /eagle/nests/{id} (plural) vs /eaglet/nest/{id}.
    nest_path = (
        "eagle/nests" if author.role == author.Role.EAGLE else "eaglet/nest"
    )
    NotificationService.create_notification(
        recipient=author,
        notification_type=Notification.NotificationType.POST_COMMENT,
        title="New comment on your post",
        message=f"{instance.author.first_name} commented on your post.",
        action_url=f"/{nest_path}/{instance.post.nest_id}",
    )


# ---------------------------------------------------------------------------
# Program enrollments (these replaced MentorshipRequest as the join flow)
# ---------------------------------------------------------------------------


def _status_changed(created, update_fields) -> bool:
    """The services save a status change with update_fields=["status", ...]."""
    return not created and "status" in (update_fields or ())


def _with_reason(message, reason) -> str:
    return f'{message} Reason: "{reason}"' if reason else message


@receiver(post_save, sender="nests.ProgramEnrollment")
def notify_on_enrollment(sender, instance, created, update_fields=None, **kwargs):
    program, mentee = instance.program, instance.mentee
    nest = program.nest

    if created and instance.status == "pending":
        NotificationService.create_notification(
            recipient=nest.eagle,
            notification_type="mentorship_request",
            title="New request to join",
            message=f'{mentee.full_name} wants to join "{program.name}".',
            action_url=f"/eagle/nests/{nest.id}/enrollments",
        )
    if not _status_changed(created, update_fields):
        return

    # Opting out is announced by the exit request below.
    outcomes = {
        "active": (
            "mentorship_approved", "Request approved!",
            f'You are now part of "{program.name}". Welcome!', f"/eaglet/nest/{nest.id}",
        ),
        "rejected": (
            "mentorship_rejected", "Request declined",
            _with_reason(f'Your request to join "{program.name}" was not approved.', instance.exit_reason),
            "/eaglet/nest",
        ),
        "released": (
            "general", "You have left the program",
            _with_reason(f'Your mentor ended your enrollment in "{program.name}".', instance.exit_reason),
            "/eaglet/nest",
        ),
        "completed": (
            "general", "Program completed!",
            f'Congratulations, you have completed "{program.name}".', "/eaglet/nest",
        ),
    }
    if instance.status in outcomes:
        kind, title, message, url = outcomes[instance.status]
        NotificationService.create_notification(
            recipient=mentee, notification_type=kind, title=title, message=message, action_url=url,
        )


@receiver(post_save, sender="nests.ProgramExitRequest")
def notify_on_exit_request(sender, instance, created, update_fields=None, **kwargs):
    program = instance.enrollment.program
    if created:
        NotificationService.create_notification(
            recipient=program.nest.eagle,
            notification_type="mentorship_request",
            title="Request to leave",
            message=_with_reason(
                f'{instance.requested_by.full_name} asked to leave "{program.name}".', instance.reason
            ),
            action_url=f"/eagle/nests/{program.nest_id}/enrollments",
        )
    elif _status_changed(created, update_fields):
        approved = instance.status == "approved"
        NotificationService.create_notification(
            recipient=instance.requested_by,
            notification_type="general",
            title="Request to leave approved" if approved else "Request to leave declined",
            message=_with_reason(
                f'You have left "{program.name}".' if approved
                else f'You are still enrolled in "{program.name}".',
                instance.decision_note,
            ),
            action_url="/eaglet/nest",
        )


@receiver(post_save, sender="content.AssignmentSubmission")
def notify_on_submission(sender, instance, created, update_fields=None, **kwargs):
    assignment = instance.assignment
    nest = assignment.nest or (assignment.module.nest if assignment.module else None)

    if created and nest:
        NotificationService.create_notification(
            recipient=nest.eagle,
            notification_type="general",
            title="Assignment submitted",
            message=f'{instance.user.full_name} submitted "{assignment.title}".',
            action_url="/eagle/grading",
        )
    elif _status_changed(created, update_fields):
        returned = instance.status == "returned"
        NotificationService.create_notification(
            recipient=instance.user,
            notification_type="assignment_graded",
            title="Changes requested" if returned else "Assignment graded",
            message=(
                f'Your mentor asked for changes to "{assignment.title}".' if returned
                else f'"{assignment.title}" was graded: {instance.grade}.'
            ),
            action_url=f"/eaglet/assignments/standalone/{assignment.id}",
        )
