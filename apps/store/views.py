"""
Store Views

Product catalog (public read, admin write), cart management, and order lifecycle.
"""

import json
import logging

from django.db import transaction
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.parsers import MultiPartParser, JSONParser, FormParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.viewsets import ViewSet

from core.permissions import IsAdmin, IsApprovedMember, IsSuperAdmin

logger = logging.getLogger(__name__)

from .serializers import (
    CategorySerializer,
    ProductListSerializer,
    ProductDetailSerializer,
    ProductCreateSerializer,
    ProductImageSerializer,
    CartSerializer,
    CartItemSerializer,
    AddToCartSerializer,
    UpdateCartItemSerializer,
    OrderListSerializer,
    OrderDetailSerializer,
    CreateOrderSerializer,
    AdminOrderListSerializer,
    AdminOrderDetailSerializer,
    AdminOrderStatusUpdateSerializer,
)
from .services import StoreService
from .models import Category, Product as ProductModel, Order
from .payments import PaystackService
from .tasks import process_successful_payment


def success(data, status_code=status.HTTP_200_OK, meta=None):
    body = {"success": True, "data": data}
    if meta:
        body["meta"] = meta
    return Response(body, status=status_code)


class CategoryViewSet(ViewSet):
    """
    GET /store/categories/        — list active categories (public)
    POST /store/categories/       — create category (admin only)
    PATCH /store/categories/<id>/ — rename, describe, hide or show (admin only)
    """

    def get_permissions(self):
        if self.action in ("create", "partial_update"):
            return [IsAuthenticated(), IsAdmin()]
        return [AllowAny()]

    def list(self, request):
        """Active categories; admins can add ?include_hidden=true."""
        is_admin = request.user.is_authenticated and request.user.is_admin
        if is_admin and request.query_params.get("include_hidden") == "true":
            categories = Category.objects.all()
        else:
            categories = StoreService.list_active_categories()
        return success(CategorySerializer(categories, many=True).data)

    def create(self, request):
        serializer = CategorySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        category = StoreService.create_category(request.user, serializer.validated_data)
        return success(CategorySerializer(category).data, status.HTTP_201_CREATED)

    def partial_update(self, request, pk=None):
        category = Category.objects.filter(pk=pk).first()
        serializer = CategorySerializer(category, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        category = StoreService.update_category(request.user, pk, serializer.validated_data)
        return success(CategorySerializer(category).data)


class ProductViewSet(ViewSet):
    """
    GET    /store/products/        — list published (public); all statuses for admin
    POST   /store/products/        — create product (admin only, accepts multipart with images)
    GET    /store/products/<id>/   — product detail (public)
    PATCH  /store/products/<id>/   — update product (admin only, accepts multipart with images)
    DELETE /store/products/<id>/   — archive product (admin only)
    """
    parser_classes = [MultiPartParser, FormParser, JSONParser]

    def get_permissions(self):
        if self.action in ("create", "partial_update", "destroy"):
            return [IsAuthenticated(), IsAdmin()]
        return [AllowAny()]

    def list(self, request):
        category_slug = request.query_params.get("category")
        search = request.query_params.get("search")
        is_admin = request.user.is_authenticated and request.user.is_admin
        if is_admin:
            statuses = [ProductModel.Status.PUBLISHED, ProductModel.Status.DRAFT]
            if request.query_params.get("include_archived") == "true":
                statuses.append(ProductModel.Status.ARCHIVED)
            qs = ProductModel.objects.filter(
                status__in=statuses
            ).select_related("category").prefetch_related("images")
            if category_slug:
                qs = qs.filter(category__slug=category_slug)
            if search:
                qs = qs.filter(name__icontains=search)
        else:
            qs = StoreService.get_published_products(category_slug, search).prefetch_related("images")
        return success(ProductListSerializer(qs, many=True).data)

    def create(self, request):
        serializer = ProductCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        product = StoreService.create_product(request.user, serializer.validated_data)
        # Handle file uploads (images field from multipart form)
        images = request.FILES.getlist("images")
        if images:
            StoreService.upload_product_images(request.user, str(product.id), images)
            product.refresh_from_db()
        return success(ProductDetailSerializer(product).data, status.HTTP_201_CREATED)

    def retrieve(self, request, pk=None):
        product = StoreService.get_product_by_id(pk, request.user)
        return success(ProductDetailSerializer(product).data)

    def partial_update(self, request, pk=None):
        serializer = ProductCreateSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        product = StoreService.update_product(request.user, pk, serializer.validated_data)
        # Handle file uploads on update too
        images = request.FILES.getlist("images")
        if images:
            StoreService.upload_product_images(request.user, str(product.id), images)
            product.refresh_from_db()
        return success(ProductDetailSerializer(product).data)

    def destroy(self, request, pk=None):
        StoreService.delete_product(request.user, pk)
        return Response({"success": True}, status=status.HTTP_200_OK)


class ProductImageUploadView(APIView):
    """
    POST /store/products/<product_id>/images/  — upload images to an existing product
    DELETE /store/products/<product_id>/images/<image_id>/  — remove a product image
    """
    permission_classes = [IsAuthenticated, IsAdmin]
    parser_classes = [MultiPartParser, FormParser]

    def post(self, request, product_id=None):
        images = request.FILES.getlist("images")
        if not images:
            return Response(
                {"success": False, "error": {"message": "No images provided."}},
                status=status.HTTP_400_BAD_REQUEST,
            )
        created = StoreService.upload_product_images(request.user, str(product_id), images)
        return success(
            ProductImageSerializer(created, many=True).data,
            status.HTTP_201_CREATED,
        )

    def delete(self, request, product_id=None, image_id=None):
        from .models import ProductImage
        deleted, _ = ProductImage.objects.filter(
            pk=image_id, product_id=product_id
        ).delete()
        if not deleted:
            return Response(
                {"success": False, "error": {"message": "Image not found."}},
                status=status.HTTP_404_NOT_FOUND,
            )
        # The product keeps a main photo as long as it has any photo.
        remaining = ProductImage.objects.filter(product_id=product_id).order_by("display_order")
        if not remaining.filter(is_primary=True).exists():
            first = remaining.first()
            if first:
                first.is_primary = True
                first.save(update_fields=["is_primary", "updated_at"])
        return Response({"success": True}, status=status.HTTP_200_OK)


class ProductBySlugView(APIView):
    """
    GET /store/products/by-slug/<slug>/  — retrieve a single published product by slug (public)
    """
    permission_classes = [AllowAny]

    def get(self, request, slug=None):
        product = StoreService.get_product_by_slug(slug)
        return success(ProductDetailSerializer(product).data)


class CartView(APIView):
    """GET /store/cart/ — get current user's cart"""
    permission_classes = [IsAuthenticated]

    def get(self, request):
        cart = StoreService.get_cart_with_items(request.user)
        return success(CartSerializer(cart).data)


class CartItemView(APIView):
    """
    POST   /store/cart/items/       — add item to cart
    PATCH  /store/cart/items/<pk>/  — update item quantity
    DELETE /store/cart/items/<pk>/  — remove item from cart
    """
    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = AddToCartSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        d = serializer.validated_data
        item = StoreService.add_to_cart(request.user, str(d["product_id"]), d["quantity"])
        return success(CartItemSerializer(item).data, status.HTTP_201_CREATED)

    def patch(self, request, pk=None):
        serializer = UpdateCartItemSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        item = StoreService.update_cart_item(request.user, pk, serializer.validated_data["quantity"])
        return success(CartItemSerializer(item).data)

    def delete(self, request, pk=None):
        StoreService.remove_from_cart(request.user, pk)
        return Response({"success": True}, status=status.HTTP_200_OK)


class OrderViewSet(ViewSet):
    """
    GET  /store/orders/              — user's order history
    POST /store/orders/              — create order from cart
    GET  /store/orders/<id>/         — order detail
    POST /store/orders/<id>/cancel/  — cancel pending order
    """
    permission_classes = [IsAuthenticated]

    def get_permissions(self):
        permissions = super().get_permissions()
        if self.action == "create":
            permissions.append(IsApprovedMember())
        return permissions

    def list(self, request):
        orders = StoreService.get_user_orders(request.user)
        return success(OrderListSerializer(orders, many=True).data)

    def create(self, request):
        serializer = CreateOrderSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        order = StoreService.create_order_from_cart(
            request.user,
            shipping_address=serializer.validated_data.get("shipping_address", {}),
        )
        return success(OrderDetailSerializer(order).data, status.HTTP_201_CREATED)

    def retrieve(self, request, pk=None):
        order = StoreService.get_order_detail(request.user, pk)
        return success(OrderDetailSerializer(order).data)

    @action(detail=True, methods=["post"])
    def cancel(self, request, pk=None):
        order = StoreService.cancel_order(request.user, pk)
        return success(OrderDetailSerializer(order).data)


class AdminOrderViewSet(ViewSet):
    """
    GET   /store/admin/orders/                     — paginated list (admin only)
    GET   /store/admin/orders/<id>/                — full detail with status history
    PATCH /store/admin/orders/<id>/update-status/  — transition status, optionally with a note

    Order management is superadmin-only: scoped (dual-role) admins manage the
    catalog but must not see customer orders / fulfilment data.
    """
    permission_classes = [IsAuthenticated, IsSuperAdmin]

    def list(self, request):
        from django.db.models import Q
        from django.core.paginator import Paginator

        qs = (
            Order.objects
            .prefetch_related("items", "status_history")
            .select_related("user")
            .order_by("-created_at")
        )

        status_filter = request.query_params.get("status")
        if status_filter:
            qs = qs.filter(status=status_filter)

        date_from = request.query_params.get("date_from")
        if date_from:
            qs = qs.filter(created_at__date__gte=date_from)

        date_to = request.query_params.get("date_to")
        if date_to:
            qs = qs.filter(created_at__date__lte=date_to)

        search = request.query_params.get("search")
        if search:
            qs = qs.filter(
                Q(user__first_name__icontains=search) |
                Q(user__last_name__icontains=search) |
                Q(user__email__icontains=search) |
                Q(guest_name__icontains=search) |
                Q(guest_email__icontains=search)
            )

        def _safe_int(raw, default):
            try:
                return int(raw)
            except (TypeError, ValueError):
                return default

        page_size = min(max(_safe_int(request.query_params.get("page_size", 20), 20), 1), 100)
        page_num = max(_safe_int(request.query_params.get("page", 1), 1), 1)
        paginator = Paginator(qs, page_size)
        page = paginator.get_page(page_num)

        return success(
            AdminOrderListSerializer(page.object_list, many=True).data,
            meta={
                "total": paginator.count,
                "page": page_num,
                "page_size": page_size,
                "pages": paginator.num_pages,
            },
        )

    def retrieve(self, request, pk=None):
        from rest_framework.exceptions import NotFound
        try:
            order = (
                Order.objects
                .prefetch_related(
                    "items", "items__product",
                    "status_history", "status_history__changed_by",
                )
                .select_related("user")
                .get(pk=pk)
            )
        except Order.DoesNotExist:
            raise NotFound("Order not found.")
        return success(AdminOrderDetailSerializer(order).data)

    @action(detail=True, methods=["patch"], url_path="update-status")
    @transaction.atomic
    def update_status(self, request, pk=None):
        from rest_framework.exceptions import NotFound
        try:
            order = Order.objects.select_for_update().get(pk=pk)
        except Order.DoesNotExist:
            raise NotFound("Order not found.")

        serializer = AdminOrderStatusUpdateSerializer(
            data=request.data, context={"order": order}
        )
        serializer.is_valid(raise_exception=True)

        new_status = serializer.validated_data["status"]
        order = StoreService.change_status(
            request.user, pk, new_status, serializer.validated_data.get("note", "")
        )

        # Fire shipped email to customer
        if new_status == Order.Status.SHIPPED:
            from apps.notifications.tasks import send_email_notification, send_guest_email_notification
            ctx = {
                "order_id": str(order.id),
                "order_short": str(order.id)[:8].upper(),
                "shipping_address": order.shipping_address,
            }
            if order.user_id:
                send_email_notification.delay(
                    str(order.user_id),
                    "Your order is on its way! 🚚",
                    "emails/order_shipped.html",
                    ctx,
                )
            elif order.guest_email:
                send_guest_email_notification.delay(
                    order.guest_email,
                    "Your order is on its way! 🚚",
                    "emails/order_shipped.html",
                    ctx,
                )

        order.refresh_from_db()
        # Re-fetch with full relations for response
        order = (
            Order.objects
            .prefetch_related(
                "items", "items__product",
                "status_history", "status_history__changed_by",
            )
            .select_related("user")
            .get(pk=pk)
        )
        return success(AdminOrderDetailSerializer(order).data)


# =============================================================================
# Payment Views (MM-20)
# =============================================================================

class InitializePaymentView(APIView):
    """
    POST /store/orders/<id>/initialize-payment/

    Initializes a Paystack transaction for the given order.
    Order must belong to request.user.

    Sets a fresh order.paystack_reference and transitions status to
    PAYMENT_PENDING before calling Paystack.

    Returns: { success: true, data: { authorization_url, reference } }
    """
    permission_classes = [IsAuthenticated]

    def post(self, request, pk=None):
        order = StoreService.start_payment_attempt(request.user, pk)
        data = PaystackService.initialize_payment(order, request.user)
        return success(data)


class VerifyPaymentView(APIView):
    """
    POST /store/orders/<id>/verify/

    Manually verifies an order's payment status against Paystack.
    Called by the frontend when polling after redirect (?verify=1).

    Returns: updated OrderDetailSerializer data
    """
    permission_classes = [IsAuthenticated]
    MAX_REFERENCES = 5  # one Paystack call each

    def post(self, request, pk=None):
        order = StoreService.get_order_detail(request.user, pk)

        references = StoreService.payment_references(order)
        if not references:
            return Response(
                {"success": False, "error": {"message": "No payment reference found for this order."}},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if order.paystack_transaction_id is None:
            self._apply_successful_payment(references[:self.MAX_REFERENCES])

        order = Order.objects.prefetch_related(
            "items", "items__product", "items__product__images"
        ).get(pk=order.pk)
        return success(OrderDetailSerializer(order).data)


    @staticmethod
    def _apply_successful_payment(references) -> None:
        """Find the attempt the customer actually paid and apply it."""
        error = None
        for reference in references:
            try:
                result = PaystackService.verify_payment(reference)
            except ValidationError as exc:
                error = exc  # e.g. an attempt whose Paystack page was never opened
                continue
            if result.get("status") == "success":
                StoreService.mark_order_paid(
                    reference, str(result.get("id", "")),
                    amount_minor=result.get("amount"),
                    currency=result.get("currency"),
                )
                return
        if error and len(references) == 1:
            raise error


@method_decorator(csrf_exempt, name="dispatch")
class PaystackWebhookView(APIView):
    """
    POST /store/webhook/paystack/

    CSRF-exempt Paystack webhook receiver.

    Security:
    - Validates HMAC-SHA512 signature BEFORE touching any data
    - Returns 400 immediately on invalid signature (no DB access)
    - Returns 200 immediately for all valid requests (prevents Paystack retries)
    - Dispatches Celery task for async processing (keeps response < 500ms)

    The Celery task (process_successful_payment) is idempotent — safe on retries.
    """
    permission_classes = [AllowAny]
    authentication_classes = []  # Paystack server-to-server: no JWT to parse

    def post(self, request):
        signature = request.META.get("HTTP_X_PAYSTACK_SIGNATURE", "")
        payload = request.body  # raw bytes — MUST be read before any parsing

        if not PaystackService.validate_webhook_signature(payload, signature):
            logger.warning("PaystackWebhookView: invalid signature rejected.")
            return Response(
                {"success": False, "error": {"message": "Invalid signature."}},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            return Response(status=status.HTTP_400_BAD_REQUEST)

        event = data.get("event", "")
        logger.info("Paystack webhook received: event=%s", event)

        if event == "charge.success":
            event_data = data.get("data", {})
            ref = event_data.get("reference", "")
            txn_id = str(event_data.get("id", ""))
            if ref:
                process_successful_payment.delay(
                    ref, txn_id,
                    amount=event_data.get("amount"),
                    currency=event_data.get("currency"),
                )
                logger.info("Dispatched process_successful_payment for ref=%s", ref)

        elif event == "refund.failed":
            event_data = data.get("data") or {}
            payment = event_data.get("transaction")
            payment = payment if isinstance(payment, dict) else {"id": payment}
            StoreService.record_failed_refund(
                reference=event_data.get("transaction_reference") or payment.get("reference") or "",
                transaction_id=payment.get("id") or "",
            )

        # Always return 200 to Paystack — including for unhandled event types.
        # A non-200 response causes Paystack to retry the webhook indefinitely.
        return Response({"status": "ok"}, status=status.HTTP_200_OK)


# ---------------------------------------------------------------------------
# TEMP STUBS — guest checkout being removed in a separate plan.
# These exist solely so apps/store/urls.py can import them. Returns 410 Gone
# so any client hitting the route gets a clear "feature removed" signal
# rather than a silent 404 or a misleading 501.
# Remove these classes AND the matching urls.py entries together.
# ---------------------------------------------------------------------------


class GuestCheckoutView(APIView):
    permission_classes = [AllowAny]

    def post(self, request, *args, **kwargs):
        return Response(
            {"detail": "Guest checkout has been removed."},
            status=status.HTTP_410_GONE,
        )


class GuestOrderDetailView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, *args, **kwargs):
        return Response(
            {"detail": "Guest checkout has been removed."},
            status=status.HTTP_410_GONE,
        )
