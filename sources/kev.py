"""CISA KEV source plugin."""


def fetch(products, start, end, api_key=None, inventory=None):
    import secbot

    return secbot.fetch_kev(products, start)


plugin = {
    "name": "CISA KEV",
    "fetch": fetch,
}

