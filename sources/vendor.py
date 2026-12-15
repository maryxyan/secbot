"""Vendor RSS/Atom source plugin."""


def fetch(products, start, end, api_key=None, inventory=None):
    import secbot

    advisories = []
    for product in products:
        for feed_url in product.feeds:
            advisories.extend(secbot.fetch_vendor_feed(product, feed_url, start))
    return advisories


plugin = {
    "name": "vendor feeds",
    "fetch": fetch,
}

