"""Regression tests for the December 2026 audit: order payment and stock."""
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

from apps.store.models import Order, OrderItem, Product
from apps.store.services import StoreService
from core.testing import approve_member

pytestmark = pytest.mark.django_db
VERIFY = "apps.store.views.PaystackService.verify_payment"
INIT = "apps.store.views.PaystackService.initialize_payment"


def client(user):
    c = APIClient()
    c.force_authenticate(user=user)
    return c


def paid(transaction_id=1):
    return {"status": "success", "amount": 2000, "currency": "GHS", "id": transaction_id}


@pytest.fixture
def product(db):
    """One in the shop, after one was reserved by `order`."""
    return Product.objects.create(name="X", price="20.00", stock_quantity=0, status="published")


@pytest.fixture
def order(eaglet_user, product):
    o = Order.objects.create(
        user=eaglet_user, status="payment_pending", total_amount="20.00", paystack_reference="R1",
    )
    OrderItem.objects.create(order=o, product=product, quantity=1, unit_price="20.00")
    return o


def stock(product):
    product.refresh_from_db()
    return product.stock_quantity


@pytest.mark.parametrize("status", ["shipped", "delivered", "refunded"])
@pytest.mark.parametrize("transaction_id", [None, "1"])
def test_rechecking_payment_never_moves_an_order_backwards(eaglet_user, order, status, transaction_id):
    Order.objects.filter(pk=order.pk).update(status=status, paystack_transaction_id=transaction_id)
    with patch(VERIFY, return_value=paid()):
        r = client(eaglet_user).post(f"/api/v1/store/orders/{order.id}/verify/", {}, format="json")
    order.refresh_from_db()
    assert r.status_code == 200 and order.status == status


def test_payment_after_cancellation_takes_stock_again(eaglet_user, order, product):
    StoreService.cancel_order(eaglet_user, order.id)
    assert stock(product) == 1
    StoreService.mark_order_paid("R1", "t", 2000, "GHS")
    order.refresh_from_db()
    assert order.status == "paid" and stock(product) == 0


def test_payment_after_cancellation_without_stock_is_flagged_for_refund(eaglet_user, order, product):
    StoreService.cancel_order(eaglet_user, order.id)
    Product.objects.filter(pk=product.pk).update(stock_quantity=0)
    for _ in range(2):  # Paystack retries webhooks
        StoreService.mark_order_paid("R1", "t", 2000, "GHS")
    order.refresh_from_db()
    assert order.status == "cancelled" and stock(product) == 0
    assert order.status_history.filter(note__startswith="REFUND NEEDED").count() == 1


def test_second_payment_is_flagged_for_refund(order):
    StoreService.mark_order_paid("R1", "t1", 2000, "GHS")
    StoreService.mark_order_paid("R1", "t2", 2000, "GHS")
    order.refresh_from_db()
    assert order.paystack_transaction_id == "t1"
    assert "t2" in order.status_history.get(note__startswith="REFUND NEEDED").note


def pay_twice(user, order):
    references = []
    for _ in range(2):
        with patch(INIT, return_value={"authorization_url": "https://pay.example.test/", "reference": "R"}):
            r = client(user).post(f"/api/v1/store/orders/{order.id}/initialize-payment/", {}, format="json")
        assert r.status_code == 200
        order.refresh_from_db()
        references.append(order.paystack_reference)
    assert references[0] != references[1]
    return references


def test_paying_on_the_first_payment_page_still_counts(eaglet_user, order):
    first, _ = pay_twice(eaglet_user, order)
    assert StoreService.mark_order_paid(first, "t", 2000, "GHS").status == "paid"


def test_verify_finds_the_attempt_that_was_paid(eaglet_user, order):
    first, _ = pay_twice(eaglet_user, order)

    def verify(reference):
        if reference == first:
            return paid()
        raise ValidationError({"payment": "Transaction reference not found."})

    with patch(VERIFY, side_effect=verify):
        client(eaglet_user).post(f"/api/v1/store/orders/{order.id}/verify/", {}, format="json")
    order.refresh_from_db()
    assert order.status == "paid"


def test_unpaid_orders_expire_and_release_stock(order, product):
    assert StoreService.expire_unpaid_orders() == 0  # still fresh
    old = timezone.now() - timedelta(hours=3)
    Order.objects.filter(pk=order.pk).update(updated_at=old)
    assert StoreService.expire_unpaid_orders() == 1
    assert StoreService.expire_unpaid_orders() == 0
    order.refresh_from_db()
    assert order.status == "cancelled" and stock(product) == 1


def test_paid_orders_do_not_expire(order, product):
    StoreService.mark_order_paid("R1", "t", 2000, "GHS")
    Order.objects.filter(pk=order.pk).update(updated_at=timezone.now() - timedelta(days=9))
    assert StoreService.expire_unpaid_orders() == 0 and stock(product) == 0


def test_admin_cancelling_an_order_releases_stock(admin_user, order, product):
    Order.objects.filter(pk=order.pk).update(status="processing")
    admin_user.is_superuser = admin_user.is_staff = True
    admin_user.save()
    r = client(admin_user).patch(
        f"/api/v1/store/admin/orders/{order.id}/update-status/", {"status": "cancelled"}, format="json",
    )
    assert r.status_code == 200, r.data
    assert stock(product) == 1


def test_ordering_needs_an_approved_profile(eaglet_user, product):
    Product.objects.filter(pk=product.pk).update(stock_quantity=3)
    StoreService.add_to_cart(eaglet_user, product.id, 3)
    assert client(eaglet_user).post("/api/v1/store/orders/", {}, format="json").status_code == 403
    assert stock(product) == 3
    approve_member(eaglet_user)
    assert client(eaglet_user).post("/api/v1/store/orders/", {}, format="json").status_code == 201
    assert stock(product) == 0
