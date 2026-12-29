from core.email_text import html_to_text


def test_leaves_out_styles_and_unescapes_entities():
    html = (
        "<html><head><title>T</title><style>.a { color: red; }</style></head>"
        "<body><h1>Eagles &amp; Eaglets</h1>\n\n\n\n<p>Hello</p></body></html>"
    )

    assert html_to_text(html) == "Eagles & Eaglets\n\nHello"


def test_keeps_button_links():
    html = '<a class="btn" href="https://x.test/verify?a=1&amp;b=2">Verify <b>email</b></a>'

    assert html_to_text(html) == "Verify email: https://x.test/verify?a=1&b=2"


def test_does_not_repeat_a_link_that_is_its_own_label():
    html = '<a href="https://x.test/a">https://x.test/a</a>'

    assert html_to_text(html) == "https://x.test/a"
