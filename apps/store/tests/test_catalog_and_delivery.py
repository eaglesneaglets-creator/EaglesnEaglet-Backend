"""Editing the catalogue and collecting a delivery address."""
import pytest

from apps.store.models import Category, Order, Product, ProductImage
from core.testing import approve_member

pytestmark = pytest.mark.django_db
PRODUCTS = "/api/v1/store/products/"


@pytest.fixture
def product(user_factory):
    return Product.objects.create(
        name="Hoodie", slug="hoodie", description="Warm", price="50.00", stock_quantity=10,
        category=Category.objects.create(name="Merch", slug="merch"),
        status=Product.Status.PUBLISHED, created_by=user_factory(email="a@test.com", role="admin", is_staff=True),
    )


def test_admin_can_clear_description_and_category(api_client, product):
    api_client.force_authenticate(user=product.created_by)
    r = api_client.patch(f"{PRODUCTS}{product.id}/", {"description": "", "category_id": ""}, format="multipart")
    assert r.status_code == 200
    product.refresh_from_db()
    assert (product.description, product.category) == ("", None)


def test_archived_products_are_listed_for_admins_only_on_request(api_client, product):
    Product.objects.update(status=Product.Status.ARCHIVED)
    archived = {"include_archived": "true"}
    assert api_client.get(PRODUCTS, archived).data["data"] == []
    api_client.force_authenticate(user=product.created_by)
    assert api_client.get(PRODUCTS).data["data"] == []
    assert len(api_client.get(PRODUCTS, archived).data["data"]) == 1


def test_list_has_the_category_slug_used_by_the_store_filter(api_client, product):
    assert api_client.get(PRODUCTS).data["data"][0]["category_slug"] == "merch"


def test_removing_the_main_photo_promotes_the_next_one(api_client, product):
    main = ProductImage.objects.create(product=product, image_url="https://x.test/1.png", is_primary=True)
    other = ProductImage.objects.create(product=product, image_url="https://x.test/2.png", display_order=1)
    api_client.force_authenticate(user=product.created_by)
    assert api_client.delete(f"{PRODUCTS}{product.id}/images/{main.id}/").status_code == 200
    other.refresh_from_db()
    assert other.is_primary


def test_order_keeps_only_a_valid_delivery_address(api_client, product, eaglet_user):
    api_client.force_authenticate(user=approve_member(eaglet_user))
    api_client.post("/api/v1/store/cart/items/", {"product_id": str(product.id)}, format="json")
    address = {"street": "1 Ring Rd", "city": "Accra", "region": "", "phone": "0244000000"}

    def order(value):
        return api_client.post("/api/v1/store/orders/", {"shipping_address": value}, format="json")

    assert order({**address, "phone": ""}).status_code == 400
    assert order({**address, "extra": "x"}).status_code == 201
    assert Order.objects.get().shipping_address == address
