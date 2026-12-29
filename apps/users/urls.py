"""
User App URL Configuration

URL routes for authentication, user management, and KYC.
"""

from django.urls import path
from . import views

app_name = 'users'

urlpatterns = [
    path('register/', views.RegisterView.as_view(), name='register'),
    path('csrf/', views.CsrfTokenView.as_view(), name='csrf-token'),
    path('login/', views.LoginView.as_view(), name='login'),
    path('logout/', views.LogoutView.as_view(), name='logout'),
    path('token/refresh/', views.CustomTokenRefreshView.as_view(), name='token-refresh'),

    path('google/login/', views.GoogleOAuthLoginView.as_view(), name='google-login'),
    path('google/callback/', views.GoogleOAuthCallbackView.as_view(), name='google-callback'),

    path('email/verify/', views.EmailVerificationView.as_view(), name='email-verify'),
    path('email/resend/', views.ResendVerificationView.as_view(), name='email-resend'),

    path('password/reset/', views.PasswordResetRequestView.as_view(), name='password-reset'),
    path('password/reset/confirm/', views.PasswordResetConfirmView.as_view(), name='password-reset-confirm'),
    path('password/change/', views.PasswordChangeView.as_view(), name='password-change'),

    path('me/', views.CurrentUserView.as_view(), name='current-user'),
    path('me/tours/', views.CompletedToursView.as_view(), name='completed-tours'),

    path('kyc/', views.MentorKYCView.as_view(), name='mentor-kyc'),
    path('kyc/step/<int:step_number>/', views.MentorKYCStepView.as_view(), name='mentor-kyc-step'),
    path('kyc/submit/', views.MentorKYCSubmitView.as_view(), name='mentor-kyc-submit'),
    path('kyc/upload/government-id/', views.UploadGovernmentIDView.as_view(), name='upload-government-id'),
    path('kyc/upload/recommendation/', views.UploadRecommendationView.as_view(), name='upload-recommendation'),

    path('eaglet/profile/', views.EagletProfileView.as_view(), name='eaglet-profile'),
    path('eaglet/onboarding/', views.EagletOnboardingView.as_view(), name='eaglet-onboarding'),
    path('eaglet/onboarding/skip/', views.EagletSkipOnboardingView.as_view(), name='eaglet-skip-onboarding'),

    path('mentor-profile/', views.MentorProfileView.as_view(), name='mentor-profile'),

    path('mentee-profile/', views.MenteeProfileView.as_view(), name='mentee-profile'),

    path('profile/submit/', views.ProfileSubmitView.as_view(), name='profile-submit'),

    path('upload/picture/', views.UploadDisplayPictureView.as_view(), name='upload-picture'),
    path('me/avatar/', views.AvatarView.as_view(), name='me-avatar'),
    path('upload/cv/', views.UploadCVView.as_view(), name='upload-cv'),

    path('admin/stats/', views.AdminDashboardStatsView.as_view(), name='admin-stats'),
    path('admin/kyc/', views.AdminKYCListView.as_view(), name='admin-kyc-list'),
    path('admin/kyc/<uuid:kyc_id>/', views.AdminKYCDetailView.as_view(), name='admin-kyc-detail'),
    path('admin/kyc/<uuid:kyc_id>/approve/', views.AdminKYCApproveView.as_view(), name='admin-kyc-approve'),
    path('admin/kyc/<uuid:kyc_id>/reject/', views.AdminKYCRejectView.as_view(), name='admin-kyc-reject'),
    path('admin/kyc/<uuid:kyc_id>/request-changes/', views.AdminKYCRequestChangesView.as_view(), name='admin-kyc-request-changes'),
    path('admin/kyc/<uuid:kyc_id>/start-review/', views.AdminKYCStartReviewView.as_view(), name='admin-kyc-start-review'),
    path('admin/kyc/<uuid:kyc_id>/notes/', views.AdminKYCNotesView.as_view(), name='admin-kyc-notes'),

    path('admin/users/', views.AdminUserListView.as_view(), name='admin-user-list'),
    path('admin/users/<uuid:user_id>/suspend/', views.AdminSuspendUserView.as_view(), name='admin-suspend-user'),
    path('admin/users/<uuid:user_id>/reactivate/', views.AdminReactivateUserView.as_view(), name='admin-reactivate-user'),

    path('me/availability/', views.MentorAvailabilityView.as_view(), name='my-availability'),
    path('me/availability/<int:slot_id>/', views.MentorAvailabilityDetailView.as_view(), name='availability-detail'),
    path('<uuid:user_id>/availability/', views.PublicMentorAvailabilityView.as_view(), name='public-availability'),

    path('mentor-application/', views.MentorApplicationView.as_view(), name='mentor-application'),
    path('mentor-application/<uuid:application_id>/withdraw/', views.MentorApplicationWithdrawView.as_view(), name='mentor-application-withdraw'),
    path('admin/mentor-applications/', views.AdminMentorApplicationListView.as_view(), name='admin-mentor-application-list'),
    path('admin/mentor-applications/<uuid:application_id>/<str:action>/', views.AdminMentorApplicationDecisionView.as_view(), name='admin-mentor-application-decision'),

    path('email/change/request/', views.EmailChangeRequestView.as_view(), name='email-change-request'),
    path('email/change/confirm/<str:token>/', views.EmailChangeConfirmView.as_view(), name='email-change-confirm'),
    path('account/delete/', views.AccountDeleteView.as_view(), name='account-delete'),
]
