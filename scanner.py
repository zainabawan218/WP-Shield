
import re
from packaging.version import Version, InvalidVersion
from packaging.specifiers import SpecifierSet


# Demo data: Sirf testing ke liye.
# Ye real WordPress vulnerability findings nahi hain.
DEMO_VULNERABILITIES = [
    {
        "plugin_slug": "demo-plugin",
        "title": "Demo Plugin Security Vulnerability",
        "affected_versions": "<=1.2.0",
        "severity": "High",
        "recommendation": "Update the plugin to a secure version."
    }
]


def scan_plugin(plugin_slug, plugin_version):

    # Plugin slug validation
    if not re.fullmatch(r"[a-z0-9-]+", plugin_slug):
        return {"error": "Invalid plugin slug."}

    # Version validation
    try:
        Version(plugin_version)
    except (InvalidVersion, TypeError):
        return {"error": "Invalid plugin version."}

    results = []

    for vulnerability in DEMO_VULNERABILITIES:

        if vulnerability["plugin_slug"] == plugin_slug:

            affected = SpecifierSet(
                vulnerability["affected_versions"]
            )

            if Version(plugin_version) in affected:
                results.append(vulnerability)

    return {
        "plugin_slug": plugin_slug,
        "plugin_version": plugin_version,
        "vulnerabilities": results,
        "risk": results[0]["severity"] if results else "Low"
    }
