"""NVD source plugin."""


def fetch(products, start, end, api_key, inventory=None):
    import secbot

    return secbot.fetch_nvd(products, start, end, api_key, inventory)


plugin = {
    "name": "NVD",
    "fetch": fetch,
}

