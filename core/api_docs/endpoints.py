"""What every API action receives and returns.

Keys are the method and the path after ``/api/v1``. See ``shapes.py`` for the
notation. By default the answer is ``{"success": true, "data": <data>}``.
"""

from dataclasses import dataclass, field

from apps.chat import serializers as chat
from apps.content import serializers as content
from apps.donations import serializers as donations
from apps.donations.models import Donation
from apps.nests import serializers as nests
from apps.nests import serializers_admin as admin_nests
from apps.notifications import serializers as notifications
from apps.points import serializers as points
from apps.store import serializers as store
from apps.users import serializers as users
from apps.users import serializers_admin as roles
from apps.users import serializers_mentor_app as mentor_app

from .schema import PAGE_META
from .shapes import ANY, DATE, DATETIME, EMAIL, FILE, URL, UUID, Choice, Either, Map, Nullable, With


@dataclass(frozen=True)
class Doc:
    summary: str
    data: object = None
    body: object = None
    query: dict = field(default_factory=dict)
    status: int = 200
    repeat_status: int | None = None  # when the same request was already handled
    message: bool = False  # answers with a "message" next to "data"
    paged: bool = False
    upload: bool = False  # sent as a form, because it can carry a file
    raw: bool = False  # answers with "data" alone, without the "success" wrapper
    extra: dict = field(default_factory=dict)  # other names next to "data"

    def response(self):
        if self.status == 204:
            return None
        if self.raw:
            return self.data
        answer = {'success': bool}
        if self.data is not None:
            answer['data'] = self.data
        if self.message:
            answer['message'] = str
        if self.paged:
            pages = {**PAGE_META['pagination'], 'next': Nullable(URL), 'previous': Nullable(URL)}
            answer['meta'] = {'pagination': pages}
        return {**answer, **self.extra}


MESSAGE = {'message': str}
KYC_ROLE = Choice('mentor', 'mentee')
KYC_DETAIL = Either(users.MentorKYCDetailSerializer, users.MenteeKYCDetailSerializer)
KYC_DECIDED = Either(
    With(users.MentorKYCDetailSerializer, role=str, role_display=str),
    With(users.MenteeKYCDetailSerializer, role=str, role_display=str),
)
KYC_RETURNED = Either(
    With(users.MentorKYCDetailSerializer, role=str), With(users.MenteeKYCDetailSerializer, role=str),
)
KYC_COUNTS = {'total': int, 'pending': int, 'approved': int, 'rejected': int, 'requires_changes': int}
PAGES = {'total': int, 'page': int, 'per_page': int, 'total_pages': int}
QUIZ = Either(
    content.ModuleAssignmentEagleSerializer,
    With(content.ModuleAssignmentSerializer, attempts_used=int, attempts_remaining=int),
)
DONATION_STARTED = {'donation_id': UUID, 'reference': str, 'status': str, 'message': str}
AMOUNTS = [{'period': str, 'amount': float}]
PREFERENCES = {'domains': [{
    'key': str, 'label': str,
    'events': [{'event_type': str, 'label': str, 'email_enabled': bool, 'inapp_enabled': bool}],
}]}
UPLOAD_LIMITS = {'resource_type': str, 'upload_url': URL, 'max_bytes': int, 'allowed_mime': [str]}

AUTH = {
    'GET /auth/csrf/': Doc('Get the CSRF token', extra={'csrf_token': str}),
    'POST /auth/register/': Doc(
        'Create an account', {'user': users.UserSerializer, 'email_sent': bool, 'message': str},
        users.UserRegistrationSerializer, status=201,
    ),
    'POST /auth/login/': Doc(
        'Sign in with email and password', {'user': users.UserSerializer, 'access': str},
        {'email': EMAIL, 'password': str},
    ),
    'POST /auth/logout/': Doc('Sign out', body={'refresh?': str}, message=True),
    'POST /auth/token/refresh/': Doc(
        'Get a new access token', body={'refresh?': str}, extra={'access': str},
    ),
    'GET /auth/google/login/': Doc(
        'Get the Google sign-in address', {'auth_url': URL}, query={'role': Choice('eagle', 'eaglet')},
    ),
    'POST /auth/google/callback/': Doc(
        'Finish signing in with Google',
        {
            'access': str, 'user': users.UserSerializer, 'is_new_user': bool,
            'kyc_status?': ANY, 'profile_status?': ANY,
        },
        {'code': str, 'state': str},
    ),
    'POST /auth/email/verify/': Doc('Confirm an email address', body=users.EmailVerificationSerializer, message=True),
    'POST /auth/email/resend/': Doc(
        'Send the confirmation email again', body=users.ResendVerificationSerializer, message=True,
    ),
    'POST /auth/email/change/request/': Doc(
        'Ask to change my email address', body=users.EmailChangeRequestSerializer, message=True,
    ),
    'GET /auth/email/change/confirm/{token}/': Doc('Confirm the new email address', message=True),
    'POST /auth/password/reset/': Doc(
        'Send a password reset link', body=users.PasswordResetRequestSerializer, message=True,
    ),
    'POST /auth/password/reset/confirm/': Doc(
        'Set a new password from the reset link', body=users.PasswordResetConfirmSerializer, message=True,
    ),
    'POST /auth/password/change/': Doc(
        'Change my password', body=users.PasswordChangeSerializer, message=True,
    ),
    'POST /auth/account/delete/': Doc('Delete my account', body=users.AccountDeleteSerializer, message=True),
    'GET /auth/me/': Doc('Get my account', users.UserSerializer),
    'PATCH /auth/me/': Doc('Change my account', users.UserSerializer, users.UserSerializer),
    'POST /auth/me/avatar/': Doc(
        'Upload my profile picture',
        {'avatar_url': Nullable(URL), 'optimized_url': Nullable(URL), 'thumbnail_url': Nullable(URL)},
        {'avatar': FILE}, upload=True, message=True,
    ),
    'DELETE /auth/me/avatar/': Doc('Remove my profile picture', {'avatar_url': Nullable(URL)}, message=True),
    'POST /auth/me/tours/': Doc('Mark a guided tour as seen', {'completed_tours': [str]}, {'tour': str}),
    'GET /auth/me/availability/': Doc('List my availability', [users.MentorAvailabilitySerializer]),
    'POST /auth/me/availability/': Doc(
        'Add an availability slot', users.MentorAvailabilitySerializer, users.MentorAvailabilitySerializer, status=201,
    ),
    'DELETE /auth/me/availability/{slot_id}/': Doc('Delete an availability slot', status=204),
    'GET /auth/{user_id}/availability/': Doc("List a mentor's availability", [users.MentorAvailabilitySerializer]),
}

PROFILES = {
    'GET /auth/eaglet/profile/': Doc('Get my mentee onboarding profile', users.EagletProfileSerializer),
    'PATCH /auth/eaglet/profile/': Doc(
        'Change my mentee onboarding profile', users.EagletProfileSerializer, users.EagletOnboardingSerializer,
    ),
    'POST /auth/eaglet/onboarding/': Doc(
        'Finish mentee onboarding', users.EagletProfileSerializer,
        users.EagletCompleteOnboardingSerializer, message=True,
    ),
    'POST /auth/eaglet/onboarding/skip/': Doc('Skip mentee onboarding', users.EagletProfileSerializer, message=True),
    'GET /auth/mentor-profile/': Doc('Get my mentor profile', users.MentorKYCNewSerializer),
    'PATCH /auth/mentor-profile/': Doc(
        'Change my mentor profile', users.MentorKYCNewSerializer, users.MentorKYCNewUpdateSerializer, message=True,
    ),
    'GET /auth/mentee-profile/': Doc('Get my mentee profile', users.MenteeKYCSerializer),
    'PATCH /auth/mentee-profile/': Doc(
        'Change my mentee profile', users.MenteeKYCSerializer, users.MenteeKYCUpdateSerializer, message=True,
    ),
    'POST /auth/profile/submit/': Doc(
        'Send my profile for review', Either(users.MentorKYCNewSerializer, users.MenteeKYCSerializer), message=True,
    ),
    'POST /auth/upload/picture/': Doc(
        'Upload the picture used for verification',
        {'display_picture': URL, 'optimized_url': Nullable(URL), 'thumbnail_url': Nullable(URL)},
        {'file': FILE}, upload=True, message=True,
    ),
    'POST /auth/upload/cv/': Doc('Upload my CV', {'cv': Nullable(URL)}, {'file': FILE}, upload=True, message=True),
    'GET /auth/kyc/': Doc('Get my mentor application form', users.MentorKYCSerializer),
    'PATCH /auth/kyc/': Doc('Change my mentor application form', users.MentorKYCSerializer, users.MentorKYCSerializer),
    'PATCH /auth/kyc/step/{step_number}/': Doc(
        'Save one step of the form (1 to 4)', users.MentorKYCSerializer,
        Either(
            users.MentorKYCStep1Serializer, users.MentorKYCStep2Serializer,
            users.MentorKYCStep3Serializer, users.MentorKYCStep4Serializer,
        ),
        message=True,
    ),
    'POST /auth/kyc/submit/': Doc('Send the form for review', users.MentorKYCSerializer, message=True),
    'POST /auth/kyc/upload/government-id/': Doc(
        'Upload an ID document', {'government_id': Nullable(URL)}, {'government_id': FILE}, upload=True, message=True,
    ),
    'POST /auth/kyc/upload/recommendation/': Doc(
        'Upload a recommendation letter', {'recommendation_letter': Nullable(URL)},
        {'recommendation_letter': FILE}, upload=True, message=True,
    ),
    'GET /auth/mentor-application/': Doc(
        'Get my application to become a mentor',
        {
            'eligible': bool, 'application': Nullable(mentor_app.MentorApplicationSerializer),
            'cooldown_until': Nullable(DATETIME),
        },
    ),
    'POST /auth/mentor-application/': Doc('Apply to become a mentor', mentor_app.MentorApplicationSerializer, status=201),
    'POST /auth/mentor-application/{application_id}/withdraw/': Doc(
        'Withdraw my application', mentor_app.MentorApplicationSerializer,
    ),
}

ADMIN = {
    'GET /auth/admin/stats/': Doc(
        'Get the admin dashboard numbers',
        {
            'users': {'total': int, 'eagles': int, 'eaglets': int, 'suspended': int},
            'kyc': {'mentor': KYC_COUNTS, 'mentee': KYC_COUNTS, 'total_pending': int},
            'recent_registrations': [{'date': DATE, 'count': int}],
            'chart_period': str,
            'recent_activity': [{
                'type': str, 'icon': str, 'icon_bg': str, 'title': str, 'description': str, 'timestamp': DATETIME,
            }],
        },
        query={'period': Choice('weekly', 'monthly')},
    ),
    'GET /auth/admin/users/': Doc(
        'List users', {'users': [users.AdminUserSerializer], 'pagination': PAGES},
        query={'role': str, 'status': str, 'search': str, 'ordering': str, 'page': int, 'per_page': int},
    ),
    'POST /auth/admin/users/{user_id}/suspend/': Doc(
        'Suspend a user', {'message': str, 'user_id': UUID, 'status': str, 'suspended_at': DATETIME}, {'reason': str},
    ),
    'POST /auth/admin/users/{user_id}/reactivate/': Doc(
        'Reactivate a user', {'message': str, 'user_id': UUID, 'status': str},
    ),
    'GET /auth/admin/kyc/': Doc(
        'List profiles to review',
        {
            'applications': [Either(
                With(users.MentorKYCListSerializer, role=str, role_display=str),
                With(users.MenteeKYCListSerializer, role=str, role_display=str),
            )],
            'summary': {
                **KYC_COUNTS, 'mentors': {'total': int, 'pending': int}, 'mentees': {'total': int, 'pending': int},
            },
            'pagination': PAGES,
        },
        query={
            'role': Choice('all', 'mentor', 'mentee'), 'status': str, 'search': str, 'ordering': str,
            'page': int, 'per_page': int,
        },
    ),
    'GET /auth/admin/kyc/{kyc_id}/': Doc('Get one profile to review', KYC_DETAIL, query={'role': KYC_ROLE}),
    'POST /auth/admin/kyc/{kyc_id}/start-review/': Doc(
        'Start reviewing a profile', {'id': UUID, 'status': str, 'status_display': str, 'message': str},
        {'role?': KYC_ROLE},
    ),
    'POST /auth/admin/kyc/{kyc_id}/approve/': Doc(
        'Approve a profile', KYC_DECIDED, With(users.KYCApprovalSerializer, **{'role?': KYC_ROLE}), message=True,
    ),
    'POST /auth/admin/kyc/{kyc_id}/reject/': Doc(
        'Reject a profile', KYC_RETURNED, With(users.KYCRejectionSerializer, **{'role?': KYC_ROLE}), message=True,
    ),
    'POST /auth/admin/kyc/{kyc_id}/request-changes/': Doc(
        'Ask for changes to a profile', KYC_RETURNED,
        With(users.KYCRequestChangesSerializer, **{'role?': KYC_ROLE}), message=True,
    ),
    'POST /auth/admin/kyc/{kyc_id}/notes/': Doc(
        'Add an internal note to a profile', {'review_notes': str, 'role': str},
        With(users.AdminInternalNoteSerializer, **{'role?': KYC_ROLE}), message=True,
    ),
    'GET /auth/admin/mentor-applications/': Doc(
        'List applications to become a mentor', [mentor_app.MentorApplicationSerializer], query={'status': str},
    ),
    'POST /auth/admin/mentor-applications/{application_id}/{action}/': Doc(
        'Approve or reject an application',
        {
            'application': mentor_app.MentorApplicationSerializer,
            'audit': [mentor_app.MentorApplicationAuditSerializer],
        },
        {'note?': str, 'reason?': str},
    ),
    'GET /admin/mentee-levels/': Doc('List the mentee levels', [nests.MenteeLevelConfigSerializer]),
    'PATCH /admin/mentee-levels/': Doc(
        'Change the mentee levels', [nests.MenteeLevelConfigSerializer], nests.MenteeLevelConfigBulkUpdateSerializer,
    ),
    'GET /admin/nests/': Doc(
        'List all nests', [admin_nests.AdminNestListSerializer], paged=True,
        query={'status': str, 'category': str, 'search': str, 'include_archived': bool},
    ),
    'POST /admin/nests/': Doc(
        'Create a nest for a mentor', admin_nests.AdminNestDetailSerializer,
        admin_nests.AdminNestCreateSerializer, status=201,
    ),
    'GET /admin/nests/{id}/': Doc('Get any nest', admin_nests.AdminNestDetailSerializer),
    'GET /admin/nests/{id}/activity/': Doc(
        "List a nest's activity", [admin_nests.NestActivitySerializer], paged=True,
    ),
    'PATCH /admin/nests/{id}/archive/': Doc('Archive a nest', admin_nests.AdminNestListSerializer),
    'PATCH /admin/nests/{id}/restore/': Doc('Restore an archived nest', admin_nests.AdminNestListSerializer),
    'DELETE /admin/nests/{id}/members/{membership_id}/': Doc('Remove a member from any nest', MESSAGE),
}

ADMIN_ROLES = {
    'GET /admin-role/eligibility/': Doc('Check whether I can ask to be an admin', roles.EligibilitySerializer),
    'GET /admin-role/requests/': Doc(
        'List requests to become an admin', [roles.AdminRoleRequestSerializer], query={'status': str},
    ),
    'POST /admin-role/requests/': Doc(
        'Ask to become an admin', roles.AdminRoleRequestSerializer, roles.SubmitEOISerializer, status=201,
    ),
    'GET /admin-role/requests/me/': Doc('Get my latest request', Nullable(roles.AdminRoleRequestSerializer)),
    'DELETE /admin-role/requests/me/': Doc('Withdraw my request', roles.AdminRoleRequestSerializer),
    'POST /admin-role/requests/{request_id}/approve/': Doc(
        'Approve a request', roles.AdminRoleRequestSerializer, roles.DecisionNoteSerializer,
    ),
    'POST /admin-role/requests/{request_id}/reject/': Doc(
        'Reject a request', roles.AdminRoleRequestSerializer, roles.RejectNoteSerializer,
    ),
    'GET /admin-role/invites/': Doc('List admin invites', [roles.AdminInviteSerializer], query={'status': str}),
    'POST /admin-role/invites/': Doc(
        'Invite someone to be an admin',
        With(roles.AdminInviteSerializer, accept_token_once=str, accept_url_once=URL),
        roles.SendInviteSerializer, status=201,
    ),
    'POST /admin-role/invites/{invite_id}/revoke/': Doc('Cancel an invite', roles.AdminInviteSerializer),
    'POST /admin-role/invites/accept/{token}/': Doc('Accept an invite', roles.AdminInviteSerializer),
    'GET /admin-role/team/': Doc('List the admins', [roles.TeamMemberSerializer]),
    'POST /admin-role/team/{user_id}/revoke/': Doc(
        "Remove someone's admin role", {'revoked': bool}, roles.RevokeAdminSerializer,
    ),
    'POST /admin-role/me/revoke/': Doc('Give up my admin role', {'revoked': bool}, {'reason?': str}),
    'POST /admin-role/me/transfer-superadmin/': Doc(
        'Hand over the superadmin role', {'successor_id': UUID, 'transferred': bool}, roles.TransferSuperadminSerializer,
    ),
    'GET /admin-role/audit/': Doc('List the last 200 changes to admin roles', [roles.AdminRoleAuditSerializer]),
}

NESTS = {
    'GET /nests/': Doc('List nests to join', [nests.NestListSerializer], paged=True),
    'POST /nests/': Doc('Create a nest', nests.NestDetailSerializer, nests.NestCreateSerializer, status=201),
    'GET /nests/{id}/': Doc('Get a nest', Either(nests.NestDetailSerializer, nests.NestPreviewSerializer)),
    'PATCH /nests/{id}/': Doc('Change my nest', nests.NestDetailSerializer, nests.NestCreateSerializer),
    'DELETE /nests/{id}/': Doc('Delete my nest', MESSAGE),
    'GET /nests/{id}/eaglets/': Doc('List the mentees of my nest', [{
        'id': UUID, 'first_name': str, 'last_name': str, 'full_name': str, 'email': EMAIL,
        'avatar_url': Nullable(URL),
    }]),
    'GET /nests/joined/': Doc('List the nests I joined', [nests.NestListSerializer]),
    'GET /nests/owned/': Doc('List the nests I lead', [nests.NestListSerializer]),
    'GET /nests/my/': Doc('List the nests I joined (old address)', [nests.NestListSerializer]),
    'GET /nests/my-requests/': Doc('List my old requests to join', [nests.MentorshipRequestSerializer]),
    'POST /nests/upload/': Doc(
        'Upload a file for a post', nests.MediaUploadResponseSerializer, {'file': FILE},
        status=201, upload=True, raw=True,
    ),
    'POST /nests/{nest_pk}/enroll/': Doc(
        'Ask to join a nest', nests.ProgramEnrollmentSerializer, nests.ProgramApplyInputSerializer, status=201,
    ),
    'GET /nests/{nest_pk}/members/': Doc('List the members of a nest', [nests.MembershipSerializer], paged=True),
    'DELETE /nests/{nest_pk}/members/{id}/': Doc('Remove a member from my nest', nests.MembershipSerializer),
    'GET /nests/{nest_pk}/requests/': Doc('List old requests to join a nest', [nests.MentorshipRequestSerializer]),
    'GET /nests/{nest_pk}/events/': Doc('List the events of a nest', [nests.NestEventSerializer]),
    'POST /nests/{nest_pk}/events/': Doc(
        'Create an event', nests.NestEventSerializer, nests.NestEventCreateSerializer, status=201,
    ),
    'PATCH /nests/{nest_pk}/events/{id}/': Doc(
        'Change an event', nests.NestEventSerializer, nests.NestEventCreateSerializer,
    ),
    'DELETE /nests/{nest_pk}/events/{id}/': Doc('Cancel an event', MESSAGE),
    'POST /nests/{nest_pk}/events/{id}/attend/': Doc(
        'Mark that I am attending an event', {'event_id': UUID, 'attended_at': DATETIME}, status=201,
    ),
    'GET /nests/{nest_pk}/posts/': Doc(
        'List the posts of a nest', [nests.NestPostSerializer], paged=True, query={'search': str},
    ),
    'POST /nests/{nest_pk}/posts/': Doc(
        'Write a post', nests.NestPostSerializer, nests.NestPostCreateSerializer, status=201,
    ),
    'POST /nests/{nest_pk}/posts/{id}/like/': Doc(
        'Like or unlike a post', nests.NestPostLikeToggleResponseSerializer, raw=True,
    ),
    'GET /nests/{nest_pk}/posts/{id}/comment-list/': Doc(
        'List the comments on a post', [nests.NestPostCommentSerializer], raw=True,
    ),
    'POST /nests/{nest_pk}/posts/{id}/comments/': Doc(
        'Comment on a post', nests.NestPostCommentSerializer, {'content': str}, status=201,
    ),
    'POST /nests/{nest_pk}/posts/{id}/comments/{comment_pk}/replies/': Doc(
        'Reply to a comment', nests.ReplySerializer, {'content': str}, status=201,
    ),
    'GET /nests/{nest_pk}/resources/': Doc(
        'List the shared files of a nest', [nests.NestResourceSerializer], paged=True,
    ),
    'POST /nests/{nest_pk}/resources/': Doc(
        'Share a file in a nest', nests.NestResourceSerializer, nests.NestResourceCreateSerializer, status=201,
    ),
}


def _crud(base, what, read, write, query=None):
    """The six standard actions, which answer without the "success" wrapper except for the list."""
    item = f'{base}{{id}}/'
    return {
        f'GET {base}': Doc(f'List {what}s', [read], paged=True, query=query or {}),
        f'POST {base}': Doc(f'Create a {what}', write, write, status=201, raw=True),
        f'GET {item}': Doc(f'Get a {what}', read, raw=True),
        f'PUT {item}': Doc(f'Replace a {what}', write, write, raw=True),
        f'PATCH {item}': Doc(f'Change a {what}', write, write, raw=True),
        f'DELETE {item}': Doc(f'Delete a {what}', status=204),
    }


PROGRAMS = {
    **_crud('/nests/programs/', 'program', nests.ProgramSerializer, nests.ProgramWriteSerializer, {'nest': UUID}),
    **_crud(
        '/nests/programs/{program_pk}/objectives/', 'program goal',
        nests.ProgramObjectiveSerializer, nests.ProgramObjectiveSerializer,
    ),
    **_crud(
        '/nests/programs/{program_pk}/objectives/{objective_pk}/rules/', 'goal rule',
        nests.ProgramObjectiveRuleSerializer, nests.ProgramObjectiveRuleSerializer,
    ),
    'GET /program-enrollments/': Doc(
        'List enrollments', [nests.ProgramEnrollmentSerializer], paged=True, query={'nest': UUID, 'status': str},
    ),
    'GET /program-enrollments/{id}/': Doc('Get an enrollment', nests.ProgramEnrollmentSerializer),
    'GET /program-enrollments/my-active/': Doc('Get my active enrollment', Nullable(nests.ProgramEnrollmentSerializer)),
    'GET /program-enrollments/my-requests/': Doc('List my enrollments', [nests.ProgramEnrollmentSerializer]),
    'POST /program-enrollments/{id}/approve/': Doc('Accept a mentee', nests.ProgramEnrollmentSerializer),
    'POST /program-enrollments/{id}/reject/': Doc(
        'Turn down a mentee', nests.ProgramEnrollmentSerializer, nests.ProgramEnrollmentDecisionInputSerializer,
    ),
    'POST /program-enrollments/{id}/release/': Doc(
        'Release a mentee from the program', nests.ProgramEnrollmentSerializer,
        nests.ProgramEnrollmentDecisionInputSerializer,
    ),
    'POST /program-enrollments/{id}/complete/': Doc(
        'Mark the program as completed', nests.ProgramEnrollmentSerializer, query={'force': bool},
    ),
    'POST /program-enrollments/{id}/opt-out-request/': Doc(
        'Ask to leave the program', nests.ProgramExitRequestSerializer,
        nests.ProgramExitRequestInputSerializer, status=201,
    ),
    'GET /program-exit-requests/': Doc(
        'List requests to leave', [nests.ProgramExitRequestSerializer], query={'nest': UUID, 'status': str},
    ),
    'POST /program-exit-requests/{id}/decide/': Doc(
        'Decide on a request to leave', nests.ProgramExitRequestSerializer, nests.ProgramExitDecisionInputSerializer,
    ),
}

CONTENT = {
    'GET /content/modules/': Doc(
        'List courses', [content.ContentModuleListSerializer], paged=True,
        query={'nest': UUID, 'created_by': UUID, 'visibility': str},
    ),
    'POST /content/modules/': Doc(
        'Create a course', content.ContentModuleDetailSerializer,
        With(content.ContentModuleCreateSerializer, **{'nest?': Nullable(UUID)}), status=201, upload=True,
    ),
    'GET /content/modules/{id}/': Doc('Get a course with its lessons', content.ContentModuleDetailSerializer),
    'PATCH /content/modules/{id}/': Doc(
        'Change a course', content.ContentModuleDetailSerializer, content.ContentModuleCreateSerializer, upload=True,
    ),
    'DELETE /content/modules/{id}/': Doc('Delete a course', status=204),
    'POST /content/modules/{id}/publish/': Doc('Publish or unpublish a course', content.ContentModuleDetailSerializer),
    'POST /content/modules/{id}/reorder/': Doc('Change the order of the lessons', body={'items': [UUID]}),
    'GET /content/modules/{module_pk}/items/': Doc('List the lessons of a course', [content.ContentItemSerializer]),
    'POST /content/modules/{module_pk}/items/': Doc(
        'Add a lesson', content.ContentItemSerializer, content.ContentItemCreateSerializer, status=201, upload=True,
    ),
    'GET /content/modules/{module_pk}/items/{id}/': Doc('Get a lesson', content.ContentItemSerializer),
    'PATCH /content/modules/{module_pk}/items/{id}/': Doc(
        'Change a lesson', content.ContentItemSerializer, content.ContentItemCreateSerializer, upload=True,
    ),
    'DELETE /content/modules/{module_pk}/items/{id}/': Doc('Delete a lesson', status=204),
    'GET /content/modules/{module_pk}/items/{id}/file/': Doc(
        "Get a link to a lesson's file", {'url': str}, query={'download': Choice('1')},
    ),
    'GET /content/modules/{module_pk}/quiz/': Doc('Get the quiz of a course', QUIZ),
    'POST /content/modules/{module_pk}/quiz/': Doc(
        'Create or replace the quiz', content.ModuleAssignmentEagleSerializer,
        content.ModuleQuizCreateSerializer, status=201,
    ),
    'DELETE /content/modules/{module_pk}/quiz/': Doc('Delete the quiz', status=204),
    'POST /content/modules/{module_pk}/quiz/attempt/': Doc(
        'Send my quiz answers',
        {
            'score': int, 'passed': bool, 'attempt_number': int, 'correct_count': int, 'total_mcq': int,
            'attempts_remaining': int,
        },
        content.QuizSubmitSerializer, status=201,
    ),
    'GET /content/modules/{module_pk}/quiz/attempts/': Doc(
        'List my quiz attempts', [content.ModuleAssignmentAttemptSerializer],
    ),
    'GET /content/assignments/': Doc(
        'List assignments', [content.AssignmentSerializer],
        query={'nest': UUID, 'module': UUID, 'assignment_type': str, 'my_assignments': str},
    ),
    'POST /content/assignments/': Doc(
        'Create an assignment', content.AssignmentSerializer,
        With(content.AssignmentCreateSerializer, **{'file?': FILE}), status=201, upload=True,
    ),
    'GET /content/assignments/{id}/': Doc('Get an assignment', content.AssignmentDetailSerializer),
    'PATCH /content/assignments/{id}/': Doc(
        'Change an assignment', content.AssignmentSerializer, content.AssignmentUpdateSerializer,
    ),
    'POST /content/assignments/{id}/submit/': Doc(
        'Hand in an assignment', content.AssignmentSubmissionSerializer, {'file': FILE, 'notes?': str},
        status=201, upload=True,
    ),
    'PATCH /content/assignments/{id}/grade/{submission_pk}/': Doc(
        'Grade a submission', content.AssignmentSubmissionSerializer, content.AssignmentGradeSerializer,
    ),
    'GET /content/assignments/submissions/': Doc(
        'List submissions to my assignments', [content.AssignmentSubmissionSerializer],
        query={'nest': UUID, 'status': str},
    ),
    'GET /content/progress/': Doc('List my lesson progress', [content.ContentProgressSerializer], query={'nest': UUID}),
    'PATCH /content/progress/{id}/': Doc(
        'Save my progress on a lesson', content.ContentProgressSerializer, content.ProgressUpdateSerializer,
    ),
    'GET /content/progress/summary/': Doc('Get my progress in numbers', content.ProgressSummarySerializer),
    'GET /content/my-progress/': Doc('Get my progress in numbers (old address)', content.ProgressSummarySerializer),
}

COMMUNITY = {
    'GET /chat/contacts/': Doc('List people I can message', [chat.UserMinimalSerializer]),
    'GET /chat/conversations/': Doc('List my conversations', [chat.ConversationSerializer]),
    'POST /chat/conversations/dm/': Doc(
        'Open a private conversation', chat.ConversationSerializer, {'user_id': UUID}, status=201,
    ),
    'GET /chat/conversations/{id}/messages/': Doc(
        'List messages', [chat.MessageSerializer], query={'before': UUID},
    ),
    'POST /chat/conversations/{id}/read/': Doc('Mark a conversation as read', {'marked_read': int}),
    'GET /chat/nest/{nest_id}/conversation/': Doc('Get the group chat of a nest', chat.ConversationSerializer),
    'GET /notifications/': Doc(
        'List my notifications', [notifications.NotificationSerializer], query={'unread': bool},
    ),
    'GET /notifications/unread/': Doc('Count my unread notifications', {'unread_count': int}),
    'PATCH /notifications/{id}/read/': Doc('Mark a notification as read'),
    'POST /notifications/read-all/': Doc('Mark all notifications as read', {'marked_count': int}),
    'GET /notifications/preferences/': Doc('Get my notification settings', PREFERENCES),
    'PATCH /notifications/preferences/': Doc(
        'Change my notification settings', PREFERENCES, notifications.NotificationPreferenceUpdateSerializer,
    ),
}

POINTS = {
    'GET /points/my/': Doc('Get my points', {
        'total_points': int, 'streak_days': int, 'breakdown': Map(int), 'rank': Nullable(int), 'badge_count': int,
    }),
    'GET /points/transactions/': Doc('List how I earned my points', [points.PointTransactionSerializer]),
    'POST /points/award/': Doc(
        'Give points to a mentee', points.PointTransactionSerializer, points.ManualPointAwardSerializer, status=201,
    ),
    'GET /points/award-budget/': Doc('Get how many points I can still give', points.AwardBudgetSerializer),
    'GET /points/leaderboard/': Doc(
        'Get the leaderboard', [points.LeaderboardEntrySerializer],
        query={'scope': Choice('global', 'nest'), 'nest': UUID, 'period': str},
    ),
    'GET /points/badges/': Doc('List badges and my progress on them', [points.BadgeSerializer]),
    'GET /points/badges/{id}/': Doc('Get a badge', points.BadgeSerializer),
    'GET /points/badges/my/': Doc('List the badges I earned', [points.UserBadgeSerializer]),
    'GET /points/my-badges/': Doc('List the badges I earned (old address)', [points.UserBadgeSerializer]),
    'GET /points/config/': Doc('List what each activity is worth', [points.PointConfigurationSerializer]),
    'PATCH /points/config/{id}/': Doc(
        'Change what an activity is worth', points.PointConfigurationSerializer, points.PointConfigurationSerializer,
    ),
    'GET /points/policy/': Doc('Get the limits on giving points', points.PointsPolicySerializer),
    'PATCH /points/policy/': Doc(
        'Change the limits on giving points', points.PointsPolicySerializer, points.PointsPolicySerializer,
    ),
}

DONATIONS = {
    'GET /donations/campaigns/': Doc('List active campaigns', [donations.CampaignListSerializer]),
    'POST /donations/campaigns/': Doc(
        'Create a campaign', donations.CampaignDetailSerializer, donations.CampaignCreateSerializer, status=201,
    ),
    'GET /donations/campaigns/{id}/': Doc('Get a campaign', donations.CampaignDetailSerializer),
    'POST /donations/otp/send/': Doc('Send a code to a phone', MESSAGE, {'phone_number': str}),
    'POST /donations/otp/verify/': Doc('Check the code', {'otp_token': str}, {'phone_number': str, 'code': str}),
    'POST /donations/initiate/': Doc(
        'Start a donation', DONATION_STARTED,
        With(donations.InitiateDonationSerializer, **{'otp_token?': str}), status=201, repeat_status=200,
    ),
    'GET /donations/status/{donation_id}/': Doc('Get the status of a donation', {
        'donation_id': UUID, 'status': str, 'campaign_title': str, 'amount': str, 'currency': str,
    }),
    'POST /donations/status/check/{donation_id}/': Doc(
        'Ask the payment company for the status', {'status': str, 'donation_id': UUID},
    ),
    'POST /donations/callback/payment/': Doc(
        'Hubtel reports a payment', {'status': Choice('received', 'ignored', 'error')}, Map(ANY), raw=True,
    ),
    'GET /donations/my-donations/': Doc('List my donations', [donations.DonationHistorySerializer]),
    'GET /donations/admin/donations/': Doc(
        'List all donations', [donations.DonationSerializer], paged=True,
        query={'days': int, 'min_amount': float, 'status': Choice(*Donation.Status.values)},
    ),
    'GET /donations/admin/stats/': Doc('Get the donation numbers', {
        'donor_count': int, 'trend': {'monthly': AMOUNTS, 'yearly': AMOUNTS},
        'total_raised': float, 'monthly_raised': float, 'total_donations': int, 'active_campaigns': int,
        'success_rate': float, 'recent_donations': [donations.DonationSerializer],
    }),
}

STORE = {
    'GET /store/categories/': Doc('List categories', [store.CategorySerializer], query={'include_hidden': bool}),
    'POST /store/categories/': Doc('Create a category', store.CategorySerializer, store.CategorySerializer, status=201),
    'PATCH /store/categories/{id}/': Doc('Change a category', store.CategorySerializer, store.CategorySerializer),
    'GET /store/products/': Doc(
        'List products', [store.ProductListSerializer],
        query={'category': str, 'search': str, 'include_archived': bool},
    ),
    'POST /store/products/': Doc(
        'Create a product', store.ProductDetailSerializer,
        With(store.ProductCreateSerializer, **{'images?': [FILE]}), status=201, upload=True,
    ),
    'GET /store/products/{id}/': Doc('Get a product', store.ProductDetailSerializer),
    'GET /store/products/by-slug/{slug}/': Doc('Get a product by its web name', store.ProductDetailSerializer),
    'PATCH /store/products/{id}/': Doc(
        'Change a product', store.ProductDetailSerializer,
        With(store.ProductCreateSerializer, **{'images?': [FILE]}), upload=True,
    ),
    'DELETE /store/products/{id}/': Doc('Delete a product'),
    'POST /store/products/{product_id}/images/': Doc(
        'Add pictures to a product', [store.ProductImageSerializer], {'images': [FILE]}, status=201, upload=True,
    ),
    'DELETE /store/products/{product_id}/images/{image_id}/': Doc('Delete a product picture'),
    'GET /store/cart/': Doc('Get my cart', store.CartSerializer),
    'POST /store/cart/items/': Doc('Add to my cart', store.CartItemSerializer, store.AddToCartSerializer, status=201),
    'PATCH /store/cart/items/{id}/': Doc(
        'Change a quantity in my cart', store.CartItemSerializer, store.UpdateCartItemSerializer,
    ),
    'DELETE /store/cart/items/{id}/': Doc('Remove from my cart'),
    'GET /store/orders/': Doc('List my orders', [store.OrderListSerializer]),
    'POST /store/orders/': Doc('Place an order', store.OrderDetailSerializer, store.CreateOrderSerializer, status=201),
    'GET /store/orders/{id}/': Doc('Get my order', store.OrderDetailSerializer),
    'POST /store/orders/{id}/cancel/': Doc('Cancel my order', store.OrderDetailSerializer),
    'POST /store/orders/{id}/initialize-payment/': Doc(
        'Start paying for an order', {'authorization_url': URL, 'reference': str},
    ),
    'POST /store/orders/{id}/verify/': Doc('Check whether an order is paid', store.OrderDetailSerializer),
    'POST /store/webhook/paystack/': Doc('Paystack reports a payment', {'status': str}, Map(ANY), raw=True),
    'GET /store/admin/orders/': Doc(
        'List all orders', [store.AdminOrderListSerializer],
        query={'status': str, 'date_from': DATE, 'date_to': DATE, 'search': str, 'page': int, 'page_size': int},
        extra={'meta': {'total': int, 'page': int, 'page_size': int, 'pages': int}},
    ),
    'GET /store/admin/orders/{id}/': Doc('Get any order', store.AdminOrderDetailSerializer),
    'PATCH /store/admin/orders/{id}/update-status/': Doc(
        'Change the status of an order', store.AdminOrderDetailSerializer, store.AdminOrderStatusUpdateSerializer,
    ),
}

OTHER = {
    'GET /analytics/eagle-dashboard/': Doc('Get the mentor dashboard', {
        'total_eaglets': int, 'pending_requests': int, 'total_modules': int, 'points_awarded': int,
        'nests': [{'id': UUID, 'name': str, 'member_count': int, 'is_full': bool}],
        'active_nests': int,
        'eaglets': [{
            'id': UUID, 'name': str, 'nest_id': UUID, 'nest_name': str, 'progress': float, 'status': str,
            'avatar': Nullable(str),
        }],
        'upcoming_sessions': [{'id': UUID, 'title': str, 'date': DATETIME, 'nest_name': str, 'link': Nullable(str)}],
        'points_by_week': [{'week': str, 'points': int}],
        'completion_by_week': [{'week': str, 'completion': float}],
    }),
    'GET /analytics/eaglet-dashboard/': Doc('Get the mentee dashboard', {
        'points': int, 'total_points': int, 'streak': int, 'streak_days': int, 'completed_items': int,
        'in_progress_items': int, 'modules_completed': int,
        'nests': [{'id': UUID, 'name': str, 'eagle_name': str, 'progress': float}],
        'pending_requests': int,
        'recent_content': [{'id': UUID, 'title': str, 'type': str, 'nestName': str, 'date': DATETIME}],
        'leaderboard_preview': [{'id': UUID, 'name': str, 'points': int}],
        'weekly_checkins': [bool], 'has_checked_in_today': bool,
    }),
    'GET /analytics/admin-dashboard/': Doc('Get the platform totals', {
        'total_users': int, 'active_nests': int, 'role_counts': Map(int), 'new_users_this_month': int,
        'pending_kyc': int,
    }),
    'GET /analytics/nest/{id}/': Doc('Get the numbers of a nest', {
        'active_members': int, 'total_modules': int, 'published_modules': int, 'completion_rate': float,
        'total_points_earned': int,
    }),
    'POST /analytics/check-in/': Doc(
        'Check in for today', {'points_earned': int, 'total_points': int, 'streak': int},
    ),
    'GET /enums/': Doc('List every status and its label', Map(Map(ANY))),
    'POST /uploads/sign/': Doc(
        'Get permission to upload a file directly',
        Either(
            {
                **UPLOAD_LIMITS, 'provider': str, 'method': str, 'headers': Map(str), 'key': str, 'file_url': URL,
            },
            {
                **UPLOAD_LIMITS, 'cloud_name': str, 'api_key': str, 'timestamp': int, 'signature': str,
                'folder': str, 'use_filename': bool, 'unique_filename': bool, 'signed_params': Map(str),
            },
        ),
        {'context': str, 'filename?': str, 'content_type?': str, 'size?': int},
    ),
}

ENDPOINTS = {
    **AUTH, **PROFILES, **ADMIN, **ADMIN_ROLES, **NESTS, **PROGRAMS, **CONTENT, **COMMUNITY, **POINTS,
    **DONATIONS, **STORE, **OTHER,
}

# Retired, or reachable only because two addresses share one view.
HIDDEN = {
    'POST /nests/{nest_pk}/requests/',
    'PATCH /nests/{nest_pk}/requests/{id}/',
    'PATCH /store/cart/items/',
    'DELETE /store/cart/items/',
    'POST /store/cart/items/{id}/',
    'DELETE /store/products/{product_id}/images/',
    'POST /store/products/{product_id}/images/{image_id}/',
}
