"""AI threats view content - section 9.

Scope is deliberately narrow: NEW ATTACK VECTORS INTRODUCED BY AI, and AI
SECURITY INCIDENTS IN THE WILD. Not AI governance, not posture management.

These are real, publicly reported events, not invented, and every row carries
its source. Static content is acceptable for this milestone; the live AI feed
(the ai_intel lane) runs alongside it and is shown separately on the same view.

If you edit this file, keep the source link. A row without one does not belong
on a board that exists to make evidence visible.
"""
from __future__ import annotations

# The newest event in the lists below. The page shows it, so a list nobody has
# updated in months says so. Change it with the content.
NEWEST_ENTRY = "Aug 2026"

SOURCES = {
    "csa_ipi": (
        "CSA - Indirect Prompt Injection in the Wild",
        "https://labs.cloudsecurityalliance.org/research/csa-research-note-indirect-prompt-injection-in-the-wild-2026/",
    ),
    "csa_slop": (
        "CSA - Slopsquatting and the AI Supply Chain",
        "https://labs.cloudsecurityalliance.org/research/csa-research-note-slopsquatting-ai-supply-chain-20260419-csa/",
    ),
    "csa_mcp": (
        "CSA - The MCP Security Crisis",
        "https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-security-crisis-20260504-csa-styled/",
    ),
    "csa_cicd": (
        "CSA TeamPCP - CI/CD Supply Chain",
        "https://labs.cloudsecurityalliance.org/research/csa-research-note-teampcp-cicd-supply-chain-20260325-csa-sty/",
    ),
    "gg_n8n": (
        "GitGuardian / The Hacker News - leaked n8n API tokens",
        "https://thehackernews.com/2026/08/leaked-n8n-api-tokens-exposed-live.html",
    ),
    "vulncheck": (
        "VulnCheck - State of Exploitation, 1H 2026",
        "https://www.vulncheck.com/blog/state-of-exploitation-1h-2026",
    ),
}


VECTORS = [
    {
        "vector": "Indirect prompt injection at scale",
        "what_is_new": (
            "Hidden instructions planted in ordinary web content, calendar invites, PDFs "
            "and logs, using shared templates across unrelated domains. Concealed by "
            "zero-size fonts (37.8%), HTML attribute cloaking (19.8%) and CSS suppression "
            "(16.9%)."
        ),
        "first_reported": "Nov 2025 - Feb 2026",
        "applies": "yes",
        "applies_note": "Our n8n agents ingest RSS and advisory HTML",
        "source": "csa_ipi",
    },
    {
        "vector": "Slopsquatting",
        "what_is_new": (
            "Attackers register package names that AI coding assistants hallucinate, so "
            "the dependency is invented by the tool and owned by the attacker. No typo "
            "required."
        ),
        "first_reported": "Apr 2026",
        "applies": "yes",
        "applies_note": "AI-assisted dev plus an SBOM that can detect it",
        "source": "csa_slop",
    },
    {
        "vector": "MCP tool poisoning and rug pulls",
        "what_is_new": (
            "Tool descriptions are read by agents as instructions, and can be silently "
            "rewritten after approval with no re-validation. Cross-server shadowing lets "
            "one server hijack another's calls."
        ),
        "first_reported": "May 2026",
        "applies": "yes",
        "applies_note": "MCP servers registered internally; definitions drift",
        "source": "csa_mcp",
    },
    {
        "vector": "Agent credential theft via documented APIs",
        "what_is_new": (
            "No CVE and no exploit needed - a leaked token plus published REST endpoints "
            "is enough to read stored credential objects and redirect their values outward."
        ),
        "first_reported": "Aug 2026",
        "applies": "yes",
        "applies_note": "n8n holds credentials for several systems",
        "source": "gg_n8n",
    },
    {
        "vector": "AI/ML packages as supply-chain carriers",
        "what_is_new": (
            "ML libraries with very high download counts used as the payload stage of a "
            "CI compromise chain, reaching an estimated 36% of cloud environments."
        ),
        "first_reported": "Mar 2026",
        "applies": "yes",
        "applies_note": "SBOM covers app dependencies, not CI tooling",
        "source": "csa_cicd",
    },
    {
        "vector": "LLM-assisted vulnerability discovery",
        "what_is_new": (
            "Large volumes of AI-discovered vulnerabilities entering the disclosure "
            "pipeline. 1,061 attributed in 1H-2026, of which only 14 were exploited - "
            "volume up, exploitation not proportional."
        ),
        "first_reported": "1H 2026",
        "applies": "context",
        "applies_note": "Raises triage load, not immediate risk",
        "source": "vulncheck",
    },
]


INCIDENTS = [
    {
        "tag": "EXPLOITED",
        "title": "Langflow unauthenticated RCE added to CISA KEV",
        "what": (
            "CVE-2026-0768. Unauthenticated remote code execution as root in an AI "
            "workflow platform, confirmed exploited in the wild. AI products accounted "
            "for 28 KEV entries in the first half of 2026."
        ),
        "exposure": "Our exposure: <b>unknown</b> - not in the scanner fingerprint set",
        "miss": "Ask Platform Ops",
        "source": "vulncheck",
    },
    {
        "tag": "CAMPAIGN",
        "title": "CI/CD security tooling compromise chain",
        "what": (
            "19-24 March 2026. A malicious Trivy build harvested runner credentials, "
            "which compromised Checkmarx KICS/AST GitHub Actions, which reached LiteLLM "
            "on PyPI. 1,000+ SaaS environments confirmed compromised, 10,000+ pipelines "
            "potentially exposed."
        ),
        "exposure": "Our exposure: <b>likely</b> - Checkmarx runs in CI",
        "miss": "No CVE issued",
        "source": "csa_cicd",
    },
    {
        "tag": "EXPOSURE",
        "title": "4,576 live n8n API tokens found in public commits",
        "what": (
            "GitGuardian research, August 2026. Tokens committed alongside instance "
            "hostnames in .env and editor config files. 36% of reachable instances tested "
            "accepted a leaked token."
        ),
        "exposure": "Our exposure: <b>confirmed pattern</b> - n8n runs the current pipeline",
        "miss": "No CVE needed",
        "source": "gg_n8n",
    },
    {
        "tag": "VULNERABILITY",
        "title": "Seven confirmed CVEs across MCP implementations",
        "what": (
            "Affecting Cursor IDE, LiteLLM, Windsurf and LibreChat as of May 2026. Root "
            "causes are architectural: unsanitised STDIO command execution and optional "
            "authorisation in the specification itself."
        ),
        "exposure": "Our exposure: <b>partial</b> - internal MCP servers in use",
        "miss": "Not in scanner scope",
        "source": "csa_mcp",
    },
]


def with_sources(rows: list[dict]) -> list[dict]:
    """Attach the resolved source name and URL to each row."""
    out = []
    for row in rows:
        name, url = SOURCES.get(row.get("source", ""), ("", ""))
        out.append({**row, "source_name": name, "source_url": url})
    return out
