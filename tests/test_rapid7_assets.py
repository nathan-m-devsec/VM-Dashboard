import rapid7_assets as r7a


def test_org_region_maps_uk_to_emea():
    assert r7a._org_region("Acme Corporate UK - Endpoints") == "EMEA"


def test_org_region_maps_us_to_americas():
    assert r7a._org_region("Acme Corporate US - Servers") == "Americas"


def test_org_region_is_none_for_a_country_code_not_in_the_map():
    assert r7a._org_region("Acme Corporate DK - Endpoints") is None


def test_org_region_is_none_when_the_org_string_doesnt_match_the_pattern():
    assert r7a._org_region("Some other org entirely") is None
    assert r7a._org_region(None) is None
