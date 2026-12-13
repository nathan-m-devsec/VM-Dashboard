"""
/api/annotations MERGE semantics -- the contract that stops bulk-apply destroying data.

  field OMITTED from the payload  -> leave whatever is already stored
  field PRESENT but empty         -> clear that field
  every field empty after merge   -> delete the annotation

Before this, the route replaced the whole record, so bulk-applying a status (which
sent four empty strings alongside it) wiped every ticket/note/tag the selected items
already carried. The store is irreplaceable -- nothing upstream can rebuild an
analyst's risk-accept note -- so these are regression tests, not nice-to-haves.
"""
import cache


HDRS = {"X-Requested-With": "fetch"}


def _post(client, **body):
    return client.post("/api/annotations", json=body, headers=HDRS)


def _store():
    _, s = cache.load("annotations")
    return s or {}


# --- omitted fields are preserved (the bulk-apply case) ----------------------

def test_omitted_fields_preserve_existing_values(client, seed_cache):
    seed_cache("annotations", {"vuln:CVE-2099-0001": {
        "status": "in_progress", "ticket": "TKT-123", "note": "waiting on vendor",
        "tags": "java", "updated": "2026-01-01"}})

    # bulk-apply sends ONLY a status
    r = _post(client, key="vuln:CVE-2099-0001", status="risk_accepted")

    assert r.status_code == 200
    e = _store()["vuln:CVE-2099-0001"]
    assert e["status"] == "risk_accepted"      # updated
    assert e["ticket"] == "TKT-123"            # preserved
    assert e["note"] == "waiting on vendor"    # preserved
    assert e["tags"] == "java"                 # preserved


def test_omitted_fields_on_a_brand_new_key_default_to_empty(client):
    r = _post(client, key="vuln:CVE-2099-0002", status="raised")

    assert r.status_code == 200
    e = _store()["vuln:CVE-2099-0002"]
    assert e["status"] == "raised"
    assert e["ticket"] == "" and e["note"] == "" and e["tags"] == ""
    assert e["updated"]                        # server stamps it


def test_partial_update_only_touches_the_fields_sent(client, seed_cache):
    seed_cache("annotations", {"kb:KB5000001": {
        "status": "raised", "ticket": "OLD-1", "note": "n", "tags": "t", "updated": "2026-01-01"}})

    _post(client, key="kb:KB5000001", ticket="NEW-2")

    e = _store()["kb:KB5000001"]
    assert e["ticket"] == "NEW-2"
    assert e["status"] == "raised" and e["note"] == "n" and e["tags"] == "t"


# --- present-but-empty clears (the single-editor case) -----------------------

def test_present_but_empty_field_clears_it(client, seed_cache):
    seed_cache("annotations", {"vuln:CVE-2099-0003": {
        "status": "raised", "ticket": "TKT-9", "note": "keep me",
        "tags": "x", "updated": "2026-01-01"}})

    # the single editor always sends all four (it pre-filled them), with ticket blanked
    _post(client, key="vuln:CVE-2099-0003", status="raised", ticket="", note="keep me", tags="x")

    e = _store()["vuln:CVE-2099-0003"]
    assert e["ticket"] == ""                   # explicitly cleared
    assert e["note"] == "keep me"              # untouched


# --- delete path (removeAnn blanks all four) ---------------------------------

def test_all_fields_explicitly_empty_deletes_the_annotation(client, seed_cache):
    seed_cache("annotations", {"asset:ws-test-01": {
        "status": "raised", "ticket": "T", "note": "n", "tags": "g", "updated": "2026-01-01"},
        "asset:ws-test-02": {"status": "raised", "ticket": "", "note": "", "tags": "",
                             "updated": "2026-01-01"}})

    _post(client, key="asset:ws-test-01", status="", ticket="", note="", tags="")

    s = _store()
    assert "asset:ws-test-01" not in s         # removed
    assert "asset:ws-test-02" in s             # unrelated entry untouched


def test_omitting_everything_does_not_delete_an_existing_annotation(client, seed_cache):
    """A payload of just {key} must be a no-op, NOT a delete -- otherwise a caller that
    forgets to send fields would silently destroy the record."""
    seed_cache("annotations", {"vuln:CVE-2099-0004": {
        "status": "raised", "ticket": "T", "note": "n", "tags": "g", "updated": "2026-01-01"}})

    _post(client, key="vuln:CVE-2099-0004")

    e = _store().get("vuln:CVE-2099-0004")
    assert e is not None
    assert (e["status"], e["ticket"], e["note"], e["tags"]) == ("raised", "T", "n", "g")


def test_bare_key_on_a_nonexistent_annotation_creates_nothing(client):
    _post(client, key="vuln:CVE-2099-0005")
    assert "vuln:CVE-2099-0005" not in _store()


# --- unchanged guards -------------------------------------------------------

def test_missing_key_still_400(client):
    assert _post(client, status="raised").status_code == 400


def test_values_are_trimmed(client):
    _post(client, key="vuln:CVE-2099-0006", status="raised", ticket="  TKT-7  ")
    assert _store()["vuln:CVE-2099-0006"]["ticket"] == "TKT-7"
