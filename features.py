"""Safe lexical domain features: never connects to a supplied URL."""
from collections import Counter
from math import log2
from urllib.parse import urlsplit
import ipaddress
import re
import tldextract

EXTRACT = tldextract.TLDExtract(suffix_list_urls=())  # no runtime network call


def host_domain(url):
    text = str(url or '').strip()
    if not text:
        return ''
    candidate = text if '://' in text else 'https://' + text
    try:
        host = (urlsplit(candidate).hostname or '').strip('.').lower()
    except ValueError:
        return ''
    if not host or len(host) > 253:
        return ''
    try:
        host = host.encode('idna').decode('ascii')
    except UnicodeError:
        return ''
    if not re.fullmatch(r'[a-z0-9.:-]+', host):
        return ''
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    ext = EXTRACT(host)
    return ext.top_domain_under_public_suffix or host


def domain_features(domain):
    """Features describe the hostname only (no live DNS, HTTP, or page fetch)."""
    d = str(domain).lower()
    labels = d.split('.')
    alphabet = [x for x in d if x not in '.-']
    frequencies = Counter(alphabet)
    entropy = -sum((n / len(alphabet)) * log2(n / len(alphabet)) for n in frequencies.values()) if alphabet else 0.0
    ext = EXTRACT(d)
    stem = ext.domain or labels[0]
    return {
        'domain_length': len(d),
        'stem_length': len(stem),
        'dot_count': d.count('.'),
        'hyphen_count': d.count('-'),
        'digit_count': sum(c.isdigit() for c in d),
        'digit_ratio': sum(c.isdigit() for c in d) / max(1, len(d)),
        'vowel_ratio': sum(c in 'aeiou' for c in stem) / max(1, len(stem)),
        'entropy': entropy,
        'longest_label': max(map(len, labels)) if labels else 0,
        'tld_length': len(ext.suffix),
        'punycode': int('xn--' in d),
        'starts_digit': int(bool(d) and d[0].isdigit()),
        'double_hyphen': int('--' in d),
    }
