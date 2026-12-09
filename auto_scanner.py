
import re
import socket
import ipaddress
import requests

from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup


def validate_target_url(target_url):

    parsed = urlparse(target_url)

    if parsed.scheme not in ("http", "https"):
        return False

    if not parsed.hostname or parsed.username or parsed.password:
        return False

    try:
        addresses = socket.getaddrinfo(
            parsed.hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80)
        )

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

    except (socket.gaierror, ValueError, OSError):
        return False

    return True


def detect_plugins(target_url):

    if not validate_target_url(target_url):
        return {"error": "Invalid or non-public website URL."}

    try:
        response = requests.get(
            target_url,
            timeout=(5, 10),
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": "WP-Shield-Educational-Scanner"}
        )

        if response.status_code != 200:
            return {"error": "Website could not be accessed."}

        content_type = response.headers.get("Content-Type", "")

        if "text/html" not in content_type.lower():
            return {"error": "Target did not return an HTML page."}

        content = bytearray()

        for chunk in response.iter_content(chunk_size=8192):
            content.extend(chunk)

            if len(content) > 2 * 1024 * 1024:
                return {"error": "Website page is too large."}

        html = bytes(content)

    except requests.RequestException:
        return {"error": "Connection failed or timed out."}

    finally:
        if "response" in locals():
            response.close()

    soup = BeautifulSoup(html, "html.parser")

    found_plugins = {}

    for tag in soup.find_all(["script", "link"]):

        asset_url = tag.get("src") or tag.get("href")

        if not asset_url:
            continue

        full_url = urljoin(target_url, asset_url)
        parsed_asset = urlparse(full_url)

        match = re.search(
            r"/wp-content/plugins/([a-zA-Z0-9_-]+)/",
            parsed_asset.path
        )

        if match:
            slug = match.group(1)

            found_plugins[slug] = {
                "plugin_slug": slug,
                "asset_version": None,
                "version_verified": False
            }

            query = dict(
                item.split("=", 1)
                for item in parsed_asset.query.split("&")
                if "=" in item
            )

            if "ver" in query:
                found_plugins[slug]["asset_version"] = query["ver"]

    return {
        "plugins": list(found_plugins.values()),
        "total_plugins": len(found_plugins)
    }
