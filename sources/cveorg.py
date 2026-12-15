"""CVE.org fallback plugin."""


def fetch(cve_ids, products=None, inventory=None, **kwargs):
    import secbot

    return secbot.fetch_cveorg_fallback(
        cve_ids,
        products or (),
        inventory,
    )


plugin = {
    "name": "CVE.org",
    "fetch": fetch,
}
