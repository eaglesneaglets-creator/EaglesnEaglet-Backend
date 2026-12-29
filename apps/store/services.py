"""
Store Services

Business logic for product catalog, cart management, and order lifecycle.
"""

import logging
import uuid
from datetime import timedelta
from decimal import Decimal

from django.conf import settings
from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone
from django.utils.text import slugify
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError

from .models import (
    Cart, CartItem, Category, Order, OrderItem, OrderStatusHistory,
    PaymentAttempt, Product, ProductImage,
)
from .payments import PaystackService

logger = logging.getLogger(__name__)


class StoreService:

    @staticmethod
    def _is_admin(user) -> bool:
        """Check admin status consistently with IsAdmin permission class."""
        return bool(getattr(user, "is_admin", False))

    # ------------------------------------------------------------------
    # Categories
    # ------------------------------------------------------------------

    @staticmethod
    def list_active_categories():
        return Category.objects.filter(is_active=True)

    @staticmethod
    @transaction.atomic
    def create_category(user, data: dict) -> Category:
        if not StoreService._is_admin(user):
            raise PermissionDenied("Only admins can create categories.")
        name = data["name"]
        slug = slugify(name)
        base = slug
        n = 1
        while Category.objects.filter(slug=slug).exists():
            slug = f"{base}-{n}"
            n += 1
        return Category.objects.create(
            name=name,
            slug=slug,
            description=data.get("description", ""),
            is_active=data.get("is_active", True),
        )

    @staticmethod
    def update_category(user, category_id: str, data: dict) -> Category:
        """Rename, describe, hide or show a category. The slug stays, so links keep working."""
        if not StoreService._is_admin(user):
            raise PermissionDenied("Only admins can change categories.")
        category = Category.objects.filter(pk=category_id).first()
        if category is None:
            raise NotFound("Category not found.")
        for field, value in data.items():
            setattr(category, field, value)
        category.save()
        return category

    # ------------------------------------------------------------------
    # Products
    # ------------------------------------------------------------------

    @staticmethod
    def get_published_products(category_slug: str = None, search: str = None):
        qs = Product.objects.filter(status=Product.Status.PUBLISHED).select_related("category")
        if category_slug:
            qs = qs.filter(category__slug=category_slug)
        if search:
            qs = qs.filter(name__icontains=search)
        return qs

    @staticmethod
    def get_product_by_slug(slug: str) -> Product:
        try:
            return Product.objects.select_related("category").prefetch_related("images").get(
                slug=slug, status=Product.Status.PUBLISHED
            )
        except Product.DoesNotExist:
            raise NotFound(f"Product '{slug}' not found.")

    @staticmethod
    def get_product_by_id(product_id: str, user=None) -> Product:
        """Drafts and archived products are visible to admins only."""
        qs = Product.objects.select_related("category").prefetch_related("images")
        if not StoreService._is_admin(user):
            qs = qs.filter(status=Product.Status.PUBLISHED)
        try:
            return qs.get(pk=product_id)
        except Product.DoesNotExist:
            raise NotFound("Product not found.")

    @staticmethod
    @transaction.atomic
    def create_product(user, data: dict) -> Product:
        if not StoreService._is_admin(user):
            raise PermissionDenied("Only admins can create products.")
        name = data["name"]
        slug = slugify(name)
        base = slug
        n = 1
        while Product.objects.filter(slug=slug).exists():
            slug = f"{base}-{n}"
            n += 1
        product = Product.objects.create(
            name=name,
            slug=slug,
            description=data.get("description", ""),
            category_id=data.get("category_id"),
            price=Decimal(str(data["price"])),
            stock_quantity=data.get("stock_quantity", 0),
            status=data.get("status", Product.Status.DRAFT),
            created_by=user,
        )
        # Handle primary image URL if provided
        image_url = data.get("image_url")
        if image_url:
            ProductImage.objects.create(
                product=product,
                image_url=image_url,
                is_primary=True,
                display_order=0,
            )
        logger.info("Product created: %s by %s", product.name, user.email)
        return product

    @staticmethod
    @transaction.atomic
    def upload_product_images(user, product_id: str, files: list, set_primary: bool = True) -> list:
        """Upload one or more images to Cloudinary and attach them to a product."""
        if not StoreService._is_admin(user):
            raise PermissionDenied("Only admins can upload product images.")
        try:
            product = Product.objects.get(pk=product_id)
        except Product.DoesNotExist:
            raise NotFound("Product not found.")

        from core.storage import upload_to_cloudinary

        created_images = []
        existing_count = product.images.count()

        for i, file in enumerate(files):
            result = upload_to_cloudinary(file, file_type="store_images")
            image_url = result.get("secure_url") or result.get("url")
            is_primary = set_primary and existing_count == 0 and i == 0
            img = ProductImage.objects.create(
                product=product,
                image_url=image_url,
                is_primary=is_primary,
                display_order=existing_count + i,
            )
            created_images.append(img)

        logger.info(
            "Uploaded %d image(s) for product %s by %s",
            len(created_images), product.name, user.email,
        )
        return created_images

    @staticmethod
    @transaction.atomic
    def update_product(user, product_id: str, data: dict) -> Product:
        if not StoreService._is_admin(user):
            raise PermissionDenied("Only admins can update products.")
        try:
            product = Product.objects.get(pk=product_id)
        except Product.DoesNotExist:
            raise NotFound("Product not found.")
        for field in ("name", "description", "stock_quantity", "status"):
            if field in data:
                setattr(product, field, data[field])
        if "category_id" in data:
            product.category_id = data["category_id"]
        if "price" in data:
            product.price = Decimal(str(data["price"]))
        product.save()
        # Update primary image if new URL provided
        image_url = data.get("image_url")
        if image_url:
            ProductImage.objects.filter(product=product, is_primary=True).delete()
            ProductImage.objects.create(
                product=product,
                image_url=image_url,
                is_primary=True,
                display_order=0,
            )
        return product

    @staticmethod
    @transaction.atomic
    def delete_product(user, product_id: str) -> None:
        if not StoreService._is_admin(user):
            raise PermissionDenied("Only admins can delete products.")
        try:
            product = Product.objects.get(pk=product_id)
        except Product.DoesNotExist:
            raise NotFound("Product not found.")
        product.status = Product.Status.ARCHIVED
        product.save(update_fields=["status"])
        logger.info("Product archived: %s by %s", product.name, user.email)

    # ------------------------------------------------------------------
    # Cart
    # ------------------------------------------------------------------

    @staticmethod
    def get_or_create_cart(user) -> Cart:
        cart, _ = Cart.objects.get_or_create(user=user)
        return cart

    @staticmethod
    def get_cart_with_items(user) -> Cart:
        cart = StoreService.get_or_create_cart(user)
        cart.items_list = CartItem.objects.filter(cart=cart).select_related(
            "product", "product__category"
        ).prefetch_related("product__images")
        return cart

    @staticmethod
    @transaction.atomic
    def add_to_cart(user, product_id: str, quantity: int = 1) -> CartItem:
        if quantity < 1:
            raise ValidationError({"quantity": "Quantity must be at least 1."})
        try:
            product = Product.objects.get(pk=product_id, status=Product.Status.PUBLISHED)
        except Product.DoesNotExist:
            raise NotFound("Product not found or not available.")
        if product.stock_quantity < quantity:
            raise ValidationError({"quantity": f"Only {product.stock_quantity} in stock."})
        cart = StoreService.get_or_create_cart(user)
        item, created = CartItem.objects.get_or_create(
            cart=cart,
            product=product,
            defaults={"quantity": quantity},
        )
        if not created:
            new_qty = item.quantity + quantity
            if product.stock_quantity < new_qty:
                raise ValidationError(
                    {"quantity": f"Cannot add {quantity} more — only {product.stock_quantity} in stock."}
                )
            item.quantity = new_qty
            item.save(update_fields=["quantity"])
        return item

    @staticmethod
    @transaction.atomic
    def update_cart_item(user, item_id: str, quantity: int) -> CartItem:
        if quantity < 1:
            raise ValidationError({"quantity": "Quantity must be at least 1."})
        try:
            item = CartItem.objects.select_related("product").get(
                pk=item_id, cart__user=user
            )
        except CartItem.DoesNotExist:
            raise NotFound("Cart item not found.")
        if item.product.stock_quantity < quantity:
            raise ValidationError(
                {"quantity": f"Only {item.product.stock_quantity} in stock."}
            )
        item.quantity = quantity
        item.save(update_fields=["quantity"])
        return item

    @staticmethod
    @transaction.atomic
    def remove_from_cart(user, item_id: str) -> None:
        deleted, _ = CartItem.objects.filter(pk=item_id, cart__user=user).delete()
        if not deleted:
            raise NotFound("Cart item not found.")

    @staticmethod
    @transaction.atomic
    def clear_cart(user) -> None:
        CartItem.objects.filter(cart__user=user).delete()

    # ------------------------------------------------------------------
    # Orders
    # ------------------------------------------------------------------

    @staticmethod
    @transaction.atomic
    def create_order_from_cart(user, shipping_address: dict = None) -> Order:
        """
        Convert the user's cart into a placed Order.

        Uses select_for_update() on products to prevent overselling under
        concurrent checkouts. Snapshots unit_price at creation time.
        Raises ValidationError if cart is empty or any item is out of stock.
        """
        cart = StoreService.get_or_create_cart(user)
        # Lock the cart before reading it. A double click sends two requests at
        # once; the second must wait and then find the cart empty, not order twice.
        Cart.objects.select_for_update().get(pk=cart.pk)
        cart_items = list(
            CartItem.objects.filter(cart=cart).select_related("product")
        )
        if not cart_items:
            raise ValidationError({"cart": "Your cart is empty."})

        # Lock products for update to prevent overselling
        product_ids = [item.product_id for item in cart_items]
        products_map = {
            p.id: p
            for p in Product.objects.select_for_update().filter(pk__in=product_ids).order_by("pk")
        }

        # Validate stock
        for item in cart_items:
            product = products_map[item.product_id]
            if product.stock_quantity < item.quantity:
                raise ValidationError(
                    {
                        "cart": f"'{product.name}' only has {product.stock_quantity} in stock "
                        f"but your cart has {item.quantity}."
                    }
                )

        # Calculate total from snapshotted prices
        total = sum(
            products_map[item.product_id].price * item.quantity
            for item in cart_items
        )

        # Create Order
        order = Order.objects.create(
            user=user,
            status=Order.Status.PENDING,
            total_amount=total,
            shipping_address=shipping_address or {},
        )

        # Create OrderItems (price snapshot) + decrement stock
        for item in cart_items:
            product = products_map[item.product_id]
            OrderItem.objects.create(
                order=order,
                product=product,
                quantity=item.quantity,
                unit_price=product.price,  # snapshot
            )
            product.stock_quantity -= item.quantity
            product.save(update_fields=["stock_quantity"])

        # Clear cart after successful order
        CartItem.objects.filter(cart=cart).delete()

        logger.info("Order created: %s for %s — total %s", order.id, user.email, total)
        return order

    @staticmethod
    def get_user_orders(user):
        return Order.objects.filter(user=user).prefetch_related(
            "items", "items__product"
        )

    @staticmethod
    def get_order_detail(user, order_id: str) -> Order:
        try:
            return Order.objects.select_related("user").prefetch_related(
                "items", "items__product", "items__product__images"
            ).get(pk=order_id, user=user)
        except Order.DoesNotExist:
            raise NotFound("Order not found.")

    # Statuses a successful payment may move to PAID.
    PAYABLE_STATUSES = (Order.Status.PENDING, Order.Status.PAYMENT_PENDING)

    @staticmethod
    @transaction.atomic
    def start_payment_attempt(user, order_id: str) -> Order:
        """Give the order a fresh Paystack reference, keeping earlier ones on record."""
        try:
            order = Order.objects.select_for_update().get(pk=order_id, user=user)
        except Order.DoesNotExist:
            raise NotFound("Order not found.")
        if order.status not in StoreService.PAYABLE_STATUSES:
            raise ValidationError(
                {"status": f"Order cannot be paid in '{order.status}' status."}
            )
        # Paystack does not allow a reference to be reused, even on retry.
        attempt = PaymentAttempt.objects.create(
            order=order, reference=f"{order.id}-{uuid.uuid4().hex[:8]}"
        )
        order.paystack_reference = attempt.reference
        order.status = Order.Status.PAYMENT_PENDING
        order.save(update_fields=["paystack_reference", "status", "updated_at"])
        return order

    @staticmethod
    def payment_references(order: Order) -> list[str]:
        """Every reference issued for this order, newest first."""
        references = list(order.payment_attempts.values_list("reference", flat=True))
        # Orders created before PaymentAttempt existed only have this field.
        if order.paystack_reference and order.paystack_reference not in references:
            references.append(order.paystack_reference)
        return references

    @staticmethod
    def _order_id_for_reference(reference: str):
        attempt = PaymentAttempt.objects.filter(reference=reference).first()
        if attempt:
            return attempt.order_id
        order = Order.objects.filter(paystack_reference=reference).only("id").first()
        if order:
            return order.id
        raise NotFound(f"Order with reference '{reference}' not found.")

    @staticmethod
    def _restock(order: Order) -> None:
        for item in order.items.all():
            Product.objects.filter(pk=item.product_id).update(
                stock_quantity=F("stock_quantity") + item.quantity
            )

    @staticmethod
    def _reserve_stock(order: Order) -> bool:
        """Take the order's items out of stock again. False if any is unavailable."""
        items = list(order.items.all())
        products = {
            p.id: p
            for p in Product.objects.select_for_update()
            .filter(pk__in=[i.product_id for i in items]).order_by("pk")
        }
        if any(products[i.product_id].stock_quantity < i.quantity for i in items):
            return False
        for item in items:
            Product.objects.filter(pk=item.product_id).update(
                stock_quantity=F("stock_quantity") - item.quantity
            )
        return True

    @staticmethod
    def _record_payment_needing_refund(order: Order, transaction_id: str, reason: str) -> None:
        """Money arrived that we can't apply to the order: leave an audit trail."""
        note = f"REFUND NEEDED: {reason} Paystack transaction {transaction_id}."
        if order.status_history.filter(note=note).exists():
            return  # webhook retry
        logger.error("Order %s: %s", order.id, note)
        OrderStatusHistory.objects.create(
            order=order, from_status=order.status, to_status=order.status, note=note,
        )

    @staticmethod
    @transaction.atomic
    def mark_order_paid(
        reference: str,
        transaction_id: str,
        amount_minor=None,
        currency: str = None,
    ) -> Order:
        """
        Apply a successful Paystack payment to its order. Safe to call repeatedly.

        ``amount_minor`` / ``currency`` are what Paystack reports was actually
        charged. When supplied they must match the order (Paystack's own
        guidance: verify amount before giving value). A mismatch is logged and
        the order is left unpaid for manual review.

        Only an unpaid order moves to PAID, so re-checking a payment never moves
        a shipped or refunded order backwards. An order that was cancelled (or
        expired) before the money arrived is revived if its items are still in
        stock; otherwise the payment is recorded as needing a refund.

        The row lock serialises concurrent webhook retries and verify calls.
        """
        order_id = StoreService._order_id_for_reference(reference)
        order = Order.objects.select_for_update().get(pk=order_id)
        transaction_id = str(transaction_id)

        if order.paystack_transaction_id:
            if order.paystack_transaction_id == transaction_id:
                logger.info("Order %s: payment already applied, skipping.", order.id)
            else:
                StoreService._record_payment_needing_refund(
                    order, transaction_id, "The order was already paid by another transaction."
                )
            return order

        revivable = order.status == Order.Status.CANCELLED
        if order.status not in StoreService.PAYABLE_STATUSES and not revivable:
            logger.info("Order %s is '%s'; payment status unchanged.", order.id, order.status)
            return order

        expected_minor = int(order.total_amount * 100)
        if amount_minor is not None:
            try:
                paid_minor = int(amount_minor)
            except (TypeError, ValueError):
                paid_minor = None
            if paid_minor != expected_minor:
                logger.error(
                    "Payment amount mismatch for order %s: expected %s, Paystack reported %s. "
                    "Order NOT marked paid.",
                    order.id, expected_minor, amount_minor,
                )
                return order
        if currency and str(currency).upper() != "GHS":
            logger.error(
                "Payment currency mismatch for order %s: Paystack reported %s. Order NOT marked paid.",
                order.id, currency,
            )
            return order

        if revivable and not StoreService._reserve_stock(order):
            StoreService._record_payment_needing_refund(
                order, transaction_id, "Paid after cancellation and the items are out of stock."
            )
            return order

        if revivable:
            OrderStatusHistory.objects.create(
                order=order, from_status=order.status, to_status=Order.Status.PAID,
                note="Payment arrived after cancellation; stock reserved again.",
            )
        order.status = Order.Status.PAID
        order.paystack_transaction_id = transaction_id
        order.save(update_fields=["status", "paystack_transaction_id", "updated_at"])
        logger.info("Order %s marked PAID. Paystack transaction: %s", order.id, transaction_id)
        return order

    @staticmethod
    @transaction.atomic
    def change_status(admin, order_id: str, new_status: str, note: str = "") -> Order:
        """Move an order on, sending the money back if a paid order is ended.

        The caller has checked that the transition is allowed. The refund is the
        last step that can fail: if Paystack refuses, nothing is saved.
        """
        order = Order.objects.select_for_update().get(pk=order_id)
        old_status = order.status
        ends_order = new_status in (Order.Status.CANCELLED, Order.Status.REFUNDED)

        if ends_order and old_status in (
            Order.Status.PENDING, Order.Status.PAYMENT_PENDING,
            Order.Status.PAID, Order.Status.PROCESSING,
        ):
            StoreService._restock(order)  # nothing has shipped yet
        if ends_order and order.paystack_transaction_id:
            new_status = Order.Status.REFUNDED

        order.status = new_status
        order.save(update_fields=["status", "updated_at"])

        if new_status == Order.Status.REFUNDED:
            if order.paystack_transaction_id:
                PaystackService.refund(order)
                outcome = f"Refund of GHS {order.total_amount} requested from Paystack."
            else:
                outcome = "No Paystack payment on this order: return the money by hand."
            note = f"{note} {outcome}".strip()

        OrderStatusHistory.objects.create(
            order=order, from_status=old_status, to_status=new_status,
            changed_by=admin, note=note,
        )
        return order

    @staticmethod
    def record_failed_refund(reference: str = "", transaction_id: str = "") -> None:
        """Paystack could not return the money: tell the admins on the order."""
        order = None
        if transaction_id:
            order = Order.objects.filter(paystack_transaction_id=str(transaction_id)).first()
        if order is None and reference:
            order = Order.objects.filter(
                Q(paystack_reference=reference) | Q(payment_attempts__reference=reference)
            ).first()
        if order is None:
            logger.error("Failed refund for an unknown payment: reference=%s id=%s", reference, transaction_id)
            return
        note = "REFUND FAILED: Paystack could not return the money. Check the Paystack dashboard."
        if order.status_history.filter(note=note).exists():
            return  # webhook retry
        logger.error("Order %s: %s", order.id, note)
        OrderStatusHistory.objects.create(
            order=order, from_status=order.status, to_status=order.status, note=note,
        )

    @staticmethod
    @transaction.atomic
    def cancel_order(user, order_id: str) -> Order:
        try:
            order = Order.objects.select_for_update().get(pk=order_id, user=user)
        except Order.DoesNotExist:
            raise NotFound("Order not found.")
        if order.status not in StoreService.PAYABLE_STATUSES:
            raise ValidationError(
                {"status": f"Cannot cancel an order in '{order.status}' status."}
            )
        StoreService._restock(order)
        order.status = Order.Status.CANCELLED
        order.save(update_fields=["status", "updated_at"])
        logger.info("Order cancelled: %s by %s", order.id, user.email)
        return order

    @staticmethod
    def expire_unpaid_orders() -> int:
        """Cancel unpaid orders past the limit and put their items back in stock."""
        cutoff = timezone.now() - timedelta(minutes=settings.STORE_UNPAID_ORDER_MINUTES)
        stale = Order.objects.filter(
            status__in=StoreService.PAYABLE_STATUSES, updated_at__lt=cutoff,
        ).values_list("pk", flat=True)

        expired = 0
        for pk in list(stale):
            with transaction.atomic():
                order = Order.objects.select_for_update().get(pk=pk)
                if order.status not in StoreService.PAYABLE_STATUSES or order.updated_at >= cutoff:
                    continue  # paid, or payment restarted, since the query above
                StoreService._restock(order)
                OrderStatusHistory.objects.create(
                    order=order, from_status=order.status, to_status=Order.Status.CANCELLED,
                    note="Cancelled automatically: not paid in time.",
                )
                order.status = Order.Status.CANCELLED
                order.save(update_fields=["status", "updated_at"])
                expired += 1
        return expired
