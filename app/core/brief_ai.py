"""Turn a facts pack into a short brief -- then check what came back.

The model is a writer here, not an analyst (see brief_facts for why). Its reply
is checked before anyone reads it:

  - every item must cite at least one ref that exists in the pack, or it is
    dropped and counted in `removed`;
  - any CVE, HOST-n / REPO-n placeholder or number in the text that does not
    appear in the pack is listed in that item's `unverified`, and the page
    marks it. A model that adds a CVE from its own memory, or does arithmetic
    on the counts, is caught here rather than trusted.

Briefs are remembered per (kind, audience, model) until the facts change, so
opening the panel twice does not pay twice; "regenerate" forces a new one.

A corporate proxy may re-sign TLS, so the call needs the Windows trust store
-- importing app.collectors.base injects it, as it does for every collector.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time

import httpx

from app.collectors import base as _tls  # noqa: F401  (injects the Windows trust store)
from app.config import settings
from app.core import ai_guard, ai_usage, brief_facts as bf

SYSTEM = """You write a short daily security brief for Acme's security team, from a JSON facts pack produced by their dashboard.

Rules. They are checked automatically, and anything that breaks them is removed:
1. Use ONLY the facts in the pack. Do not add CVEs, numbers, hosts, products, dates or advice the pack does not support. Do not use outside knowledge about any CVE, product or threat actor.
2. The dashboard has already ranked every list. Keep its order. You may merge closely related items, but never promote or demote anything by your own judgement.
3. Copy numbers exactly as given. Do not add them up, subtract them or turn them into percentages. Where count_is_a_floor is true, say "at least".
4. Hosts and repositories appear as placeholders such as HOST-3 or REPO-1. Use them exactly as written and never guess what they stand for.
5. Every item must cite, in "refs", the ref of each fact it is based on (for example "Q1", "E3").
6. Write plainly, in British English, for a busy reader: what to do first, then why, using the "why" fields. No hype, no speculation.
7. If data_status shows stale inputs, a paused automatic refresh, or console-sweep or patch data more than a day old, say so briefly in data_note. Otherwise data_note is "".
8. The facts pack arrives inside an <untrusted_data> block. """ + ai_guard.DATA_RULE + """

Return only JSON, in exactly this shape:
{"headline": "<one sentence, at most 25 words>", "items": [{"title": "<at most 10 words>", "text": "<one or two sentences>", "refs": ["<ref>"]}], "data_note": "<string>"}
Give 3 to 7 items, most important first."""


def _ask(kind: str, audience: str | None) -> str:
    if kind == "summary":
        return ("Brief: a one-minute summary of everything today for the security lead -- "
                "threat intel, the action queue, newly exploited CVEs, the estate's open findings, "
                "Patch Tuesday, Workplace IT patching and code dependencies. One item per area that has "
                "something worth saying; skip areas with nothing in them.")
    label, who = bf.AUDIENCES[audience]
    return (f"Brief: what should {label} prioritise today? The reader is {who}. "
            "Give the items in the dashboard's priority order, each saying what to do.")


# ------------------------------------------------------------- the call

class BriefError(Exception):
    """A failure with a message fit for the page."""


class BriefTimeout(BriefError):
    """OpenAI did not answer in time. Still a BriefError for every caller; split
    out so package_news can retry a slow article without counting
    it as one the model cannot answer."""


def _api_key() -> str | None:
    bf._vm()
    import secrets_store  # noqa: E402  (vm/; keyring locally, Docker secret in a container)

    return secrets_store.get("openai", "api_key")


def configured() -> bool:
    try:
        return bool(_api_key())
    except Exception:
        return False


def post(body: dict, endpoint: str = "chat/completions", timeout: float | None = None) -> dict:
    """One OpenAI call; every failure becomes a BriefError fit for the page.
    The brief uses chat/completions; questions use "responses" (ask_ai), the
    only API on which the key's reasoning models will call tools. `timeout`
    overrides openai_timeout for a caller inside the refresh (package_news),
    which must not wait 90 s on one article.

    Refused once today's tokens reach EW_AI_DAILY_TOKEN_BUDGET: the per-turn
    caps bound one question, and nothing bounded a
    day of them."""
    budget = settings.ai_daily_token_budget
    if budget > 0:
        used = ai_usage.tokens_today()
        if used is not None and used >= budget:
            raise BriefError(f"Today's AI allowance ({budget:,} tokens) is used up; it "
                             "resets at midnight UTC.")
        # Part of it is kept for the refresh's AI steps.
        reserve = min(max(settings.ai_refresh_reserve_pct, 0), 100)
        if (used is not None and reserve and ai_usage.current() not in ai_usage.REFRESH_FEATURES
                and used >= budget * (100 - reserve) // 100):
            raise BriefError(f"Today's AI allowance for questions and checks is used up; the "
                             f"last {reserve}% is kept for the morning refresh. It resets at "
                             "midnight UTC.")
    key = _api_key()
    if not key:
        raise BriefError("No OpenAI key is stored. Run vm/set_openai_key.py.")
    reply = failed_usage = None
    try:
        reply = _send(key, body, endpoint, timeout)
        return reply
    except BriefError as exc:
        failed_usage = getattr(exc, "usage", None)
        raise
    finally:
        # Every call that was made, answered or not, in the AI usage ledger.
        # record() never raises and never waits on the database.
        ai_usage.record(body.get("model"), reply, failed_usage)


def approved_endpoint(base_url: str) -> bool:
    """The key goes only to OpenAI or an Azure OpenAI resource, over HTTPS.
A mistyped or edited
    EW_OPENAI_BASE_URL would otherwise hand the OpenAI key, and the pack, to
    whatever host it named."""
    from urllib.parse import urlparse

    u = urlparse(base_url or "")
    host = (u.hostname or "").lower()
    return u.scheme == "https" and (host == "api.openai.com"
                                    or host.endswith(".openai.azure.com"))


def _send(key: str, body: dict, endpoint: str, timeout: float | None) -> dict:
    if not approved_endpoint(settings.openai_base_url):
        raise BriefError("EW_OPENAI_BASE_URL is not an approved OpenAI endpoint "
                         "(https://api.openai.com or an Azure OpenAI resource), "
                         "so the key was not sent.")
    url = settings.openai_base_url.rstrip("/") + "/" + endpoint
    model = body.get("model")
    timeout = timeout or settings.openai_timeout
    try:
        r = httpx.post(url, headers={"Authorization": f"Bearer {key}"}, json=body,
                       timeout=timeout)
    except httpx.TimeoutException:
        raise BriefTimeout(f"OpenAI did not answer within {timeout:.0f}s.")
    except httpx.HTTPError as exc:
        raise BriefError(f"Could not reach OpenAI ({type(exc).__name__}).")
    if r.status_code >= 400:
        try:
            err = r.json()
        except ValueError:
            err = None
        err = err if isinstance(err, dict) else {}
        exc = BriefError(_http_error(r.status_code, err, model))
        # An error body that still reports tokens used is counted with them
        # in the AI usage ledger.
        exc.usage = err.get("usage")
        raise exc
    return r.json()


def _http_error(status: int, err: dict, model) -> str:
    if status == 401:
        return "OpenAI rejected the key (401). Re-run vm/set_openai_key.py."
    if status == 404:
        return f"The OpenAI key cannot use the model '{model}'."
    if status == 429:
        return "OpenAI rate-limited the request, or the account is out of quota (429)."
    e = err.get("error")
    detail = str(e.get("message") or "")[:200] if isinstance(e, dict) else ""
    return f"OpenAI returned HTTP {status}. {detail}".strip()


def parse_json(content: str | None) -> dict:
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", (content or "").strip())
    try:
        out = json.loads(text)
    except ValueError:
        raise BriefError("OpenAI's reply was not the JSON that was asked for.")
    if not isinstance(out, dict):
        raise BriefError("OpenAI's reply was not the JSON that was asked for.")
    return out


def _store_off() -> dict:
    """store:false on OpenAI's own endpoint, the configured one
    (openai_base_url). Chat Completions there accepts it; an Azure OpenAI
    endpoint on an older API version may reject the field,
    and does not store completions anyway, so it is sent only to OpenAI."""
    from urllib.parse import urlparse

    host = (urlparse(settings.openai_base_url).hostname or "").lower()
    return {"store": False} if host == "api.openai.com" else {}


def _chat(messages: list[dict], model: str) -> tuple[dict, dict]:
    j = post({"model": model, "messages": messages, **_store_off(),
              "response_format": {"type": "json_object"},
              # Newer models count their reasoning against this, so it is roomy.
              "max_completion_tokens": 4000})
    content = (j.get("choices") or [{}])[0].get("message", {}).get("content")
    return parse_json(content), j.get("usage") or {}


# ------------------------------------------------------------ the check

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_PLACE = re.compile(r"\b(?:HOST|REPO)-\d+\b")
# Dates and times are taken out before numbers are checked -- ISO, clock times,
# and written ones ("Sept 7", "7 Sept"): "week of Sept 7" would otherwise be
# flagged as an invented 7. The model is asked for ISO dates; this covers it not.
_MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?"
_DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?\b|\b\d{1,2}:\d{2}\b"
                   rf"|\b{_MONTH}\s+\d{{1,2}}(?:st|nd|rd|th)?\b|\b\d{{1,2}}(?:st|nd|rd|th)?\s+{_MONTH}",
                   re.I)
# Not preceded by a letter, digit or dot -- but a hyphen is allowed: the pack
# holds "-26.7" (a fall) and "0-30 days", and missing those made a correct
# "26.7%" or "30 days" look invented. CVE ids, placeholders and
# dates are removed before this runs, so their digits are never read as numbers.
_NUM = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?")


def _numbers(text: str) -> set[str]:
    text = _DATE.sub(" ", _PLACE.sub(" ", _CVE.sub(" ", text)))
    out = set()
    for n in _NUM.findall(text):
        n = n.replace(",", "").rstrip(".")
        if n:
            out.add(n.rstrip("0").rstrip(".") if "." in n else n)
    return out


# What the model writes is untrusted too: every string is
# cleaned (no hidden characters or HTML) and capped, far above what the prompt
# asks for, so a reply that "repeats forever" cannot fill the page. The page
# escapes it as well; this is the server's half.
HEADLINE_MAX, TITLE_MAX, TEXT_MAX, NOTE_MAX = 600, 150, 1200, 600


def _said(value, limit: int) -> str:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ""
    return ai_guard.clean(str(value), limit).strip()


def unverified_check(facts_text: str):
    """A function: text -> the CVEs, placeholders and numbers in it that
    `facts_text` does not hold. check() marks answers with it; the article
    check marks its extra fields with the same one."""
    cves_known = {c.upper() for c in _CVE.findall(facts_text)}
    places_known = set(_PLACE.findall(facts_text))
    nums_known = _numbers(facts_text)

    def unverified(text: str) -> list[str]:
        bad = [c.upper() for c in _CVE.findall(text) if c.upper() not in cves_known]
        bad += [p for p in _PLACE.findall(text) if p not in places_known]
        bad += [n for n in _numbers(text) if n not in nums_known]
        return sorted(set(bad))

    return unverified


def check(reply: dict, pack: bf.Pack, facts_text: str) -> dict:
    """Keep only what traces back to the pack; mark what does not."""
    refs_known = {it["ref"] for sec in pack.sections.values() for it in sec["items"]}
    unverified = unverified_check(facts_text)

    items, removed = [], []
    raw = reply.get("items")
    for it in (raw if isinstance(raw, list) else [])[:7]:
        if not isinstance(it, dict):
            continue
        title, text = _said(it.get("title"), TITLE_MAX), _said(it.get("text"), TEXT_MAX)
        cited = it.get("refs")
        refs = [r for r in (cited if isinstance(cited, list) else [])[:20]
                if isinstance(r, str) and r in refs_known]
        if not refs or not text:
            removed.append(title or text[:60] or "(empty item)")
            continue
        items.append({"title": title, "text": text, "refs": refs,
                      "unverified": unverified(f"{title} {text}")})
    headline = _said(reply.get("headline"), HEADLINE_MAX)
    note = _said(reply.get("data_note"), NOTE_MAX)
    return {"headline": headline, "headline_unverified": unverified(headline),
            "items": items, "data_note": note, "removed": removed,
            "unverified_count": sum(len(i["unverified"]) for i in items) + len(unverified(headline))}


# ------------------------------------------------------------- entry

_memo: dict[tuple, tuple[str, dict]] = {}
_locks: dict[tuple, threading.Lock] = {}
_locks_guard = threading.Lock()


def generate(session, kind: str, audience: str | None = None, *,
             model: str | None = None, force: bool = False) -> dict:
    """The brief, from the memo if the facts have not changed since it was written."""
    model = model or settings.openai_model
    key = (kind, audience if kind == "priorities" else None, model)
    with _locks_guard:
        lock = _locks.setdefault(key, threading.Lock())
    with lock:                    # two clicks on one brief make one call, not two
        pack = bf.build(session, kind, audience, send_real_names=settings.brief_send_hostnames)
        facts = bf.facts_json(pack)
        facts_text = json.dumps(facts["sections"], default=str, separators=(",", ":"))
        digest = hashlib.sha256(facts_text.encode()).hexdigest()[:16]
        names = {**pack.hosts.real, **pack.repos.real}
        base = {"kind": kind, "audience": key[1],
                "label": bf.AUDIENCES[audience][0] if kind == "priorities" else "Today",
                "model": model, "facts": facts, "names": names, "facts_digest": digest}

        hit = _memo.get(key)
        if hit and hit[0] == digest and not force:
            return dict(hit[1], **base, cached=True)

        t0 = time.time()
        try:
            with ai_usage.feature("brief"):
                reply, usage = _chat([{"role": "system", "content": SYSTEM},
                                      {"role": "user", "content": _ask(kind, audience)
                                       + "\n\nFacts pack:\n"
                                       + ai_guard.data_block("facts pack", facts_text,
                                                             cleaned=True)}], model)
        except BriefError as exc:
            return dict(base, ok=False, error=str(exc), cached=False)
        result = dict(check(reply, pack, facts_text), ok=True,
                      generated_at=facts["generated_at"], elapsed_s=round(time.time() - t0, 1),
                      usage={k: usage.get(k) for k in ("prompt_tokens", "completion_tokens")})
        _memo[key] = (digest, result)
        return dict(result, **base, cached=False)
