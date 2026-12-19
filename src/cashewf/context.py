"""Shared native observation provenance checks. No network or storage access."""
import ipaddress
import re

DNS_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.IGNORECASE | re.ASCII)


def validate_domain(domain: str) -> None:
    labels = domain.split('.')
    if len(labels) < 2 or len(domain) > 253 or not all(DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError('invalid domain')


def controller_host(host: str, domain: str) -> str:
    """Accept an in-domain controller hostname or an explicit IP override."""
    if host.casefold() == domain.casefold():
        # The domain hostname is a valid controller target when it resolves.
        return host
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if (not host.casefold().endswith('.' + domain.casefold())
            or not all(DNS_LABEL.fullmatch(label) for label in host.split('.'))):
        raise ValueError('controller must be a hostname in the selected domain or an IP address')
    return host
