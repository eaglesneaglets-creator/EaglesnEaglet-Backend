"""
Donation Services

Business logic for campaign management and Hubtel mobile money donation flow.
"""

import logging
import hmac
import secrets
import uuid
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.db import IntegrityError, models, transaction
from django.utils import timezone
from rest_framework.exceptions import NotFound, ValidationError

from .hubtel import HubtelClient, HubtelSMSClient, PaymentOutcomeUnknown
from .models import Campaign, Donation

logger = logging.getLogger(__name__)


class DonationService:

    # How long a mobile money prompt can still be approved (generous).
    PROMPT_LIFETIME = timedelta(minutes=30)

    # ------------------------------------------------------------------
    # Campaigns
    # ------------------------------------------------------------------

    @staticmethod
    def list_active_campaigns():
        """List active campaigns with annotated count + prefetched recent donors
        so the serializer's `donation_count` + `recent_donors` method fields
        don't fire N+1 queries (audit perf hotspot fix).
        """
        from django.db.models import Count, Q, Prefetch
        from .models import Donation

        recent_donors_qs = (
            Donation.objects
            .filter(status=Donation.Status.SUCCESS)
            .order_by("-created_at")
        )
        return (
            Campaign.objects
            .filter(is_active=True)
            .select_related("created_by")
            .annotate(
                donation_count=Count(
                    "donations",
                    filter=Q(donations__status=Donation.Status.SUCCESS),
                ),
            )
            .prefetch_related(
                Prefetch(
                    "donations",
                    queryset=recent_donors_qs,
                    to_attr="_prefetched_success_donations",
                ),
            )
        )

    @staticmethod
    def get_campaign(campaign_id: str) -> Campaign:
        try:
            return Campaign.objects.select_related("created_by").get(id=campaign_id)
        except Campaign.DoesNotExist:
            raise NotFound("Campaign not found.")

    @staticmethod
    @transaction.atomic
    def create_campaign(user, data: dict) -> Campaign:
        return Campaign.objects.create(
            created_by=user,
            title=data["title"],
            description=data.get("description", ""),
            goal_amount=data["goal_amount"],
            image_url=data.get("image_url", ""),
            start_date=data.get("start_date"),
            end_date=data.get("end_date"),
        )

    # ------------------------------------------------------------------
    # Donations — initiate
    # ------------------------------------------------------------------

    @staticmethod
    def find_by_idempotency_key(key, phone_number: str) -> Donation | None:
        """Return the donation already created for this key and phone, if any."""
        if not key:
            return None
        return Donation.objects.filter(
            idempotency_key=key,
            phone_number=HubtelClient.format_phone(phone_number),
        ).first()

    @staticmethod
    def donation_response(donation: Donation) -> dict:
        return {
            "donation_id": str(donation.id),
            "reference": donation.hubtel_reference,
            "status": donation.status,
            "message": (
                "A payment prompt has been sent to your phone. "
                "Please approve the payment to complete your donation."
            ),
        }

    @staticmethod
    def initiate_donation(
        campaign_id,
        amount,
        phone_number: str,
        donor_name: str,
        frequency: str,
        is_anonymous: bool,
        message: str,
        donor=None,
        network: str = None,
        idempotency_key=None,
    ) -> dict:
        """
        Create a pending Donation and call the Hubtel API to send a
        mobile money prompt to the donor's phone.

        Deliberately NOT one transaction: the row must be committed before
        Hubtel is called, so a charge can always be matched to a donation even
        if our request times out or the callback arrives first.

        Returns a dict with donation_id, reference, and a user-facing message.
        The actual status update happens via the Hubtel callback webhook.
        """
        try:
            campaign = Campaign.objects.get(id=campaign_id, is_active=True)
        except Campaign.DoesNotExist:
            raise NotFound("Campaign not found or is no longer active.")

        phone = HubtelClient.format_phone(phone_number)
        # Use frontend-provided network or auto-detect
        channel = network or HubtelClient.detect_channel(phone)
        reference = f"DON-{uuid.uuid4().hex[:12].upper()}"

        try:
            with transaction.atomic():
                donation = Donation.objects.create(
                    campaign=campaign,
                    donor=donor,
                    amount=amount,
                    phone_number=phone,
                    donor_name=donor_name,
                    hubtel_reference=reference,
                    frequency=frequency,
                    is_anonymous=is_anonymous,
                    message=message,
                    status=Donation.Status.PENDING,
                    idempotency_key=idempotency_key,
                )
        except IntegrityError:
            # The same request arrived twice at once; the other one is handling it.
            existing = DonationService.find_by_idempotency_key(idempotency_key, phone)
            if existing is None:
                raise ValidationError({"payment": "Please start your donation again."})
            return DonationService.donation_response(existing)

        callback_url = f"{settings.BACKEND_URL}/api/v1/donations/callback/payment/"
        # Only a still-pending row may be changed below: the callback can win the race.
        pending = Donation.objects.filter(id=donation.id, status=Donation.Status.PENDING)

        try:
            hubtel_response = HubtelClient.initiate_payment(
                reference=reference,
                amount=float(amount),
                phone=phone,
                channel=channel,
                donor_name=donor_name,
                callback_url=callback_url,
            )
        except ValidationError:
            # Hubtel definitely did not start this payment.
            pending.update(status=Donation.Status.FAILED)
            raise
        except PaymentOutcomeUnknown:
            # The donor may still get a prompt. Keep the donation pending so the
            # callback or a status check can settle it.
            logger.warning("Donation %s left pending: Hubtel outcome unknown", reference)
        else:
            # v1 API returns TransactionId at top level; v2 returns Data.SessionId
            session_id = (
                hubtel_response.get("TransactionId")
                or (hubtel_response.get("Data") or {}).get("SessionId", "")
            )
            if session_id:
                pending.update(
                    hubtel_session_id=session_id, status=Donation.Status.PROCESSING,
                )

        donation.refresh_from_db()
        logger.info(
            "Donation initiated: reference=%s campaign=%s amount=%s %s",
            reference,
            campaign.title,
            amount,
            campaign.currency,
        )
        return DonationService.donation_response(donation)

    # ------------------------------------------------------------------
    # Donations — webhook callback
    # ------------------------------------------------------------------

    @staticmethod
    def process_callback(callback_data: dict, verify_with_provider: bool = True) -> Donation:
        """
        Idempotent handler for Hubtel payment callbacks.

        Hubtel posts to our callback URL after the donor approves or
        rejects the mobile money prompt.

        ``verify_with_provider`` (default True): the callback body is treated as
        untrusted and its claimed status is IGNORED. The callback only acts as
        a trigger for a server-to-server status check with Hubtel, which alone
        decides SUCCESS/FAILED. Pass False only for a callback whose signature
        has been verified.

        Idempotency: terminal donations are never re-processed.
        """
        # v1 API: reference is top-level ClientReference or ClientState
        # v2 API: reference is in Data.ClientReference (kept for safety)
        data = callback_data.get("Data") or {}
        if not isinstance(data, dict):
            data = {}
        reference = (
            callback_data.get("ClientReference")
            or callback_data.get("ClientState")
            or data.get("ClientReference")
        )

        if not reference:
            logger.warning("Hubtel callback received without reference")
            raise ValidationError({"callback": "Missing payment reference."})

        if verify_with_provider:
            try:
                donation = Donation.objects.get(hubtel_reference=reference)
            except Donation.DoesNotExist:
                logger.error("Hubtel callback for unknown reference: %s", reference)
                raise NotFound("Donation not found.")
            claimed = str(callback_data.get("Status") or "").lower()
            DonationService.check_and_update_status(
                str(donation.id),
                provider_reported_failure=claimed in ("failed", "failure", "cancelled", "unpaid"),
            )
            donation.refresh_from_db()
            return donation

        return DonationService._apply_trusted_callback(reference, callback_data)

    @staticmethod
    @transaction.atomic
    def _apply_trusted_callback(reference: str, callback_data: dict) -> Donation:
        """Apply a signature-verified callback's status to the donation."""
        try:
            donation = (
                Donation.objects.select_for_update()
                .select_related("campaign")
                .get(hubtel_reference=reference)
            )
        except Donation.DoesNotExist:
            logger.error("Hubtel callback for unknown reference: %s", reference)
            raise NotFound("Donation not found.")

        # Idempotency guard: terminal states are final.
        if donation.status in (Donation.Status.SUCCESS, Donation.Status.FAILED):
            logger.info("Duplicate callback for already-final donation %s", reference)
            return donation

        # v1 API: success indicated by ResponseCode == "0000" or Status == "Success"
        # v2 API: top-level Status == "Success" (kept for safety)
        status_str = callback_data.get("Status", "")
        response_code = callback_data.get("ResponseCode", "")
        order_info = callback_data.get("OrderInfo", {})
        is_successful = (
            response_code == "0000"
            or status_str.lower() == "success"
            or order_info.get("Payment", {}).get("IsSuccessful", False)
        )

        if is_successful:
            DonationService._mark_success(donation)
        else:
            donation.status = Donation.Status.FAILED
            donation.save(update_fields=["status"])
            logger.info("Donation FAILED: reference=%s", reference)

        return donation

    @staticmethod
    def _mark_success(donation: Donation) -> None:
        """Settle a donation as paid. Call with the row locked, inside a transaction.

        The only path to SUCCESS, so the campaign total and the confirmation
        email each happen exactly once however the payment was confirmed.
        """
        donation.status = Donation.Status.SUCCESS
        donation.save(update_fields=["status"])
        # Atomically increment campaign total
        Campaign.objects.filter(id=donation.campaign_id).update(
            current_amount=models.F("current_amount") + donation.amount
        )
        logger.info(
            "Donation SUCCESS: reference=%s amount=%s campaign=%s",
            donation.hubtel_reference, donation.amount, donation.campaign_id,
        )

        def _send_confirmation():
            from .tasks import send_donation_confirmation_email

            try:
                send_donation_confirmation_email.delay(str(donation.id))
            except Exception:
                logger.warning("Failed to enqueue confirmation email for donation %s", donation.id)

        transaction.on_commit(_send_confirmation)

    # ------------------------------------------------------------------
    # Donations — manual status check (fallback when callback fails)
    # ------------------------------------------------------------------

    @staticmethod
    @transaction.atomic
    def check_and_update_status(donation_id: str, provider_reported_failure: bool = False) -> dict:
        """
        Check Hubtel for transaction status and update donation if needed.
        Used as fallback when webhook callback fails.

        Returns dict with current status.
        """
        try:
            donation = Donation.objects.select_related("campaign").get(id=donation_id)
        except Donation.DoesNotExist:
            raise NotFound("Donation not found.")

        # If already in terminal state, return current status
        if donation.status in (Donation.Status.SUCCESS, Donation.Status.FAILED):
            return {
                "status": donation.status,
                "donation_id": str(donation.id),
            }

        # Query Hubtel for current status
        hubtel_response = HubtelClient.check_transaction_status(donation.hubtel_reference)
        data = hubtel_response.get("data", {})

        hubtel_status = data.get("status", "").lower()
        logger.info("Hubtel status check for %s: %s", donation.hubtel_reference, hubtel_status)

        # Update status in database
        donation = Donation.objects.select_for_update().get(id=donation_id)

        # Another callback/status check may have completed while the provider
        # request was in flight. Re-check after acquiring the row lock so the
        # campaign total is incremented exactly once.
        if donation.status in (Donation.Status.SUCCESS, Donation.Status.FAILED):
            return {
                "status": donation.status,
                "donation_id": str(donation.id),
            }

        # "unpaid" is also what a prompt the donor has not approved yet looks
        # like, so it only means failure once the prompt is over: Hubtel called
        # back to say so, or the prompt has expired.
        prompt_over = provider_reported_failure or (
            timezone.now() - donation.created_at > DonationService.PROMPT_LIFETIME
        )
        if hubtel_status == "paid":
            DonationService._mark_success(donation)
        elif hubtel_status in ("failed", "cancelled") or (hubtel_status == "unpaid" and prompt_over):
            donation.status = Donation.Status.FAILED
            donation.save(update_fields=["status"])
            logger.info("Donation FAILED (status check): reference=%s", donation.hubtel_reference)
        # Else: still pending, leave as-is

        return {
            "status": donation.status,
            "donation_id": str(donation.id),
        }

    @staticmethod
    def settle_open_donations() -> int:
        """Ask Hubtel about donations whose callback never arrived."""
        now = timezone.now()
        open_ids = Donation.objects.filter(
            status__in=(Donation.Status.PENDING, Donation.Status.PROCESSING),
            created_at__lt=now - timedelta(minutes=5),
            created_at__gt=now - timedelta(days=2),
        ).order_by("created_at").values_list("id", flat=True)[:100]

        settled = 0
        for donation_id in list(open_ids):
            try:
                result = DonationService.check_and_update_status(str(donation_id))
            except (NotFound, ValidationError) as exc:
                logger.warning("Could not check donation %s: %s", donation_id, exc)
                continue
            if result["status"] in (Donation.Status.SUCCESS, Donation.Status.FAILED):
                settled += 1
        return settled

    # ------------------------------------------------------------------
    # Analytics
    # ------------------------------------------------------------------

    @staticmethod
    def _donation_trend(successful, now) -> dict:
        """Totals for the last 6 months and the last 5 years, empty periods included."""
        from django.db.models import Sum
        from django.db.models.functions import TruncMonth

        by_month = {
            (row["month"].year, row["month"].month): row["total"]
            for row in successful.annotate(month=TruncMonth("created_at"))
            .values("month").annotate(total=Sum("amount")).order_by("month")
        }
        months = [divmod(now.year * 12 + now.month - 1 - back, 12) for back in range(5, -1, -1)]
        return {
            "monthly": [
                {"period": f"{year}-{month + 1:02d}", "amount": by_month.get((year, month + 1), 0)}
                for year, month in months
            ],
            "yearly": [
                {
                    "period": str(year),
                    "amount": sum(total for (y, _), total in by_month.items() if y == year),
                }
                for year in range(now.year - 4, now.year + 1)
            ],
        }

    @staticmethod
    def get_admin_stats() -> dict:
        """Aggregate stats for the admin analytics dashboard."""
        from django.db.models import Sum

        successful = Donation.objects.filter(status=Donation.Status.SUCCESS)
        all_donations = Donation.objects.all()

        # Current calendar month
        now = timezone.now()
        month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

        total_raised = successful.aggregate(total=Sum("amount"))["total"] or 0
        monthly_raised = (
            successful.filter(created_at__gte=month_start)
            .aggregate(total=Sum("amount"))["total"] or 0
        )
        total_donations = successful.count()
        active_campaigns = Campaign.objects.filter(is_active=True).count()
        total_attempts = all_donations.count()
        success_rate = (
            round(total_donations / total_attempts * 100, 1) if total_attempts else 0.0
        )
        recent = successful.select_related("campaign", "donor").order_by("-created_at")[:10]
        # Members count once by account, guests once by phone number.
        donor_count = (
            successful.exclude(donor=None).values("donor").distinct().count()
            + successful.filter(donor=None).values("phone_number").distinct().count()
        )

        return {
            "donor_count": donor_count,
            "trend": DonationService._donation_trend(successful, timezone.localtime(now)),
            "total_raised": total_raised,
            "monthly_raised": monthly_raised,
            "total_donations": total_donations,
            "active_campaigns": active_campaigns,
            "success_rate": success_rate,
            "recent_donations": recent,
        }


class OtpService:
    """
    Phone verification via one-time passcode (OTP) for anonymous donors.

    Flow:
      1. send_otp(phone)    → generates 6-digit code, caches it, sends SMS
      2. verify_otp(phone, code) → validates code, stores a verified token
      3. consume_verified_token(phone) → checks token exists, deletes it (one-use)

    All state lives in Redis (Django cache) — no database writes.
    TTLs:
      - OTP code:          5 minutes  (300 s)
      - Verified token:   10 minutes  (600 s)
      - Rate-limit key:    1 minute   (60 s)  — max 3 sends per minute per phone
    """

    OTP_TTL = 300       # seconds
    TOKEN_TTL = 600     # seconds
    RATE_TTL = 60       # seconds
    MAX_SENDS = 3       # per RATE_TTL window
    MAX_SENDS_PER_HOUR = 10
    MAX_WRONG_CODES = 5  # per code, then a new code is needed

    @classmethod
    def _otp_key(cls, phone: str) -> str:
        return f"otp:{phone}"

    @classmethod
    def _token_key(cls, phone: str) -> str:
        return f"otp_verified:{phone}"

    @classmethod
    def _rate_key(cls, phone: str) -> str:
        return f"otp_rate:{phone}"

    @classmethod
    def _hourly_key(cls, phone: str) -> str:
        return f"otp_hourly:{phone}"

    @classmethod
    def _wrong_key(cls, phone: str) -> str:
        return f"otp_wrong:{phone}"

    @staticmethod
    def _count(key: str, timeout: int) -> int:
        """Add one to a counter that starts, and expires, with its first use."""
        cache.add(key, 0, timeout=timeout)
        try:
            return cache.incr(key)
        except ValueError:  # expired between the two calls
            cache.set(key, 1, timeout=timeout)
            return 1

    @classmethod
    def send_otp(cls, phone: str) -> None:
        """
        Generate a 6-digit OTP, store it in cache, and send via Hubtel SMS.
        Raises ValidationError if the rate limit is exceeded or SMS fails.
        """
        # Rate limiting: allow at most MAX_SENDS per RATE_TTL window
        rate_key = cls._rate_key(phone)
        send_count = cache.get(rate_key, 0)
        if send_count >= cls.MAX_SENDS:
            raise ValidationError(
                {"phone": "Too many verification attempts. Please wait a minute and try again."}
            )

        if cls._count(cls._hourly_key(phone), 3600) > cls.MAX_SENDS_PER_HOUR:
            raise ValidationError(
                {"phone": "Too many codes requested for this number. Please try again in an hour."}
            )

        # Generate and store OTP
        otp_code = f"{secrets.randbelow(1_000_000):06d}"
        cache.set(cls._otp_key(phone), otp_code, timeout=cls.OTP_TTL)
        cache.delete(cls._wrong_key(phone))

        # Increment rate counter (set with TTL only on first send)
        if send_count == 0:
            cache.set(rate_key, 1, timeout=cls.RATE_TTL)
        else:
            cache.set(rate_key, send_count + 1, timeout=cls.RATE_TTL)

        # Send SMS — raises ValidationError on failure
        message = (
            f"Your Eagles & Eaglets verification code is: {otp_code}. "
            f"Valid for 5 minutes. Do not share this code."
        )
        HubtelSMSClient.send_sms(to=phone, content=message)
        logger.info("OTP sent to phone ending ...%s", phone[-4:])

    @classmethod
    def verify_otp(cls, phone: str, code: str) -> str:
        """
        Validate the OTP. On success, stores a verified token and returns it.
        The token is a UUID string the frontend must pass with the donation request.
        Raises ValidationError on wrong/expired code.
        """
        stored = cache.get(cls._otp_key(phone))
        if stored is None:
            raise ValidationError(
                {"code": "Verification code has expired. Please request a new one."}
            )
        # Counted before comparing, so parallel guesses can't slip past the limit.
        attempts = cls._count(cls._wrong_key(phone), cls.OTP_TTL)
        if attempts > cls.MAX_WRONG_CODES:
            cache.delete(cls._otp_key(phone))
            raise ValidationError(
                {"code": "Too many wrong codes. Please request a new one."}
            )
        if not hmac.compare_digest(stored.encode(), code.strip().encode()):
            raise ValidationError({"code": "Invalid verification code."})

        # Code is correct — delete it (single-use) and issue a verified token
        cache.delete(cls._otp_key(phone))
        token = uuid.uuid4().hex
        cache.set(cls._token_key(phone), token, timeout=cls.TOKEN_TTL)
        logger.info("OTP verified for phone ending ...%s", phone[-4:])
        return token

    @classmethod
    def consume_verified_token(cls, phone: str, token: str) -> bool:
        """
        Check that `token` matches the stored verified token for `phone`,
        then delete it so it cannot be reused.

        Returns True if valid, raises ValidationError otherwise.
        """
        stored_token = cache.get(cls._token_key(phone))
        if not stored_token or stored_token != token:
            raise ValidationError(
                {"otp_token": "Phone verification required. Please verify your phone number first."}
            )
        cache.delete(cls._token_key(phone))
        return True
