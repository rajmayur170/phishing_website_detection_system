
import re
import ipaddress

from urllib.parse import urlparse, parse_qs

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "goo.gl", "is.gd", "ow.ly",
    "buff.ly", "rebrand.ly"
]

SUSPICIOUS_WORDS = [
    "login", "verify", "account",
    "secure", "update", "signin",
    "password", "banking", "confirm",
    "webscr", "wallet"
]

def extract_features(url):

    url = str(url).strip()

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    features = {}

    features["url_length"] = len(url)
    features["domain_length"] = len(hostname)
    features["path_length"] = len(path)
    features["query_length"] = len(query)

    features["dot_count"] = url.count(".")
    features["hyphen_count"] = url.count("-")
    features["at_count"] = url.count("@")
    features["question_count"] = url.count("?")
    features["ampersand_count"] = url.count("&")
    features["equal_count"] = url.count("=")
    features["underscore_count"] = url.count("_")
    features["percent_count"] = url.count("%")
    features["slash_count"] = url.count("/")
    features["colon_count"] = url.count(":")
    features["digit_count"] = sum(c.isdigit() for c in url)

    features["digit_ratio"] = (
        features["digit_count"] / max(len(url), 1)
    )

    features["https"] = int(parsed.scheme == "https")
    features["has_ip"] = has_ip

    features["subdomain_count"] = max(
        len(hostname.split(".")) - 2, 0
    )

    features["has_port"] = int(parsed.port is not None)
    features["has_punycode"] = int("xn--" in hostname.lower())

    features["has_shortener"] = int(
        any(s in hostname.lower() for s in SHORTENERS)
    )

    lower_url = url.lower()

    features["suspicious_word_count"] = sum(
        word in lower_url for word in SUSPICIOUS_WORDS
    )

    features["query_parameter_count"] = len(
        parse_qs(query)
    )

    features["has_fragment"] = int(bool(parsed.fragment))

    features["double_slash_in_path"] = int(
        "//" in path
    )

    return features
