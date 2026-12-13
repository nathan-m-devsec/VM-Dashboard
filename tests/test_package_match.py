"""
package_match.py -- advisory package name vs the packages we pull.

The brief was explicit: prefer false positives to missed true positives. These
tests pin that direction, so a later "tidy-up" that tightens matching has to
turn one of them red deliberately rather than quietly trade away recall.
"""
from app.core import package_match as pm


# --- the forms the same library is written in across ecosystems ---

def test_npm_scope_matches_the_unscoped_inventory_entry():
    assert pm.matches("@astrojs/node", "astrojs/node")


def test_maven_coordinate_matches_its_bare_artifact():
    assert pm.matches("ch.qos.logback:logback-classic", "logback-classic")


def test_bare_artifact_matches_the_full_coordinate():
    assert pm.matches("logback-classic", "ch.qos.logback:logback-classic")


def test_go_module_path_matches_its_final_element():
    assert pm.matches("github.com/gin-gonic/gin", "gin-gonic/gin")


def test_case_is_irrelevant():
    # PyPI advisories say GitPython; the inventory says gitpython.
    assert pm.matches("GitPython", "gitpython")


def test_plain_names_match():
    assert pm.matches("fastify", "fastify")
    assert pm.matches("event-stream", "event-stream")


# --- the guard that keeps the feature usable ---

def test_a_generic_word_alone_does_not_match_everything():
    """"node" or "core" would otherwise match thousands of unrelated packages.
    That is not a useful false positive, it is noise that buries the real ones."""
    assert not pm.matches("node", "some-unrelated-node-thing")
    assert not pm.matches("core", "jackson-core")
    assert pm.keys("api") == set()


def test_a_scoped_name_still_matches_despite_a_generic_tail():
    """Dropping "node" as a standalone key must not drop @astrojs/node."""
    assert pm.matches("@astrojs/node", "@astrojs/node")
    assert pm.matches("@astrojs/node", "astrojs/node")


def test_very_short_names_are_not_matched_on():
    assert pm.keys("xz") == set()
    assert not pm.matches("xz", "org.tukaani:xz")


def test_unrelated_packages_do_not_match():
    assert not pm.matches("fastify", "lodash")
    assert not pm.matches("tornado", "requests")


def test_empty_and_none_are_safe():
    assert pm.keys(None) == set()
    assert pm.keys("") == set()
    assert not pm.matches(None, "lodash")
    assert not pm.matches("lodash", None)


# --- the index, which is how this runs at estate scale ---

def test_index_finds_the_same_things_as_direct_matching():
    names = ["ch.qos.logback:logback-classic", "lodash", "@astrojs/node", "fastify"]
    idx = pm.index(names)
    assert pm.find("logback-classic", idx) == {"ch.qos.logback:logback-classic"}
    assert pm.find("@astrojs/node", idx) == {"@astrojs/node"}
    assert pm.find("fastify", idx) == {"fastify"}
    assert pm.find("nothing-like-this", idx) == set()


def test_index_agrees_with_matches_across_a_mixed_set():
    advisories = ["GitPython", "@astrojs/node", "logback-classic", "node", "xz"]
    packages = ["gitpython", "astrojs/node", "ch.qos.logback:logback-classic",
                "lodash", "org.tukaani:xz"]
    idx = pm.index(packages)
    for a in advisories:
        via_index = pm.find(a, idx)
        direct = {p for p in packages if pm.matches(a, p)}
        assert via_index == direct, a


# ---------------------------------------------------------- scope is identity

"""A slash-separated prefix is part of the package's IDENTITY, not decoration.

Found by paging the live malware feed: ten days of advisories produced three
matches, all three cross-scope, all three wrong. @cat-gen/material is a typosquat
published by somebody else entirely -- no dependency on @mui/material can ever
pull it. Since these land as P1 on the Exposure Wall, a guaranteed-wrong match
is not a false positive worth having.

The separator is the test, not a leading "@": the inventory stores some scoped
names with the @ already stripped.
"""


def test_two_npm_scopes_sharing_a_name_do_not_match():
    assert not pm.matches("@cat-gen/material", "@mui/material")
    assert not pm.matches("@nubjs/types", "@babel/types")
    assert not pm.matches("@osl-design/react", "@emotion/react")


def test_a_scoped_name_does_not_match_the_bare_package():
    """@osl-design/react is not react, in either direction."""
    assert not pm.matches("@osl-design/react", "react")
    assert not pm.matches("react", "@osl-design/react")


def test_the_rule_holds_when_the_at_sign_is_already_stripped():
    """The inventory stores "astrojs/node"; a rule keyed on "@" would miss this
    and leave the hole open for exactly the names that reach it stripped."""
    assert not pm.matches("cat-gen/material", "mui/material")


def test_the_same_scope_still_matches_with_or_without_the_at():
    assert pm.matches("@astrojs/node", "astrojs/node")
    assert pm.matches("@mui/material", "mui/material")


def test_a_go_module_path_does_not_match_on_its_last_element():
    assert not pm.matches("github.com/evil-actor/gin", "github.com/gin-gonic/gin")


def test_maven_keeps_matching_on_the_bare_artifact():
    """The colon case is unchanged: the group varies between how an advisory
    writes a coordinate and how the inventory stores it, and the artifact is
    the package."""
    assert pm.matches("ch.qos.logback:logback-classic", "logback-classic")
    assert pm.matches("logback-classic", "ch.qos.logback:logback-classic")
    assert pm.matches("com.google.guava:guava", "guava")


def test_a_real_scoped_match_still_works_through_the_index():
    idx = pm.index(["@mui/material", "lodash", "ch.qos.logback:logback-classic"])
    assert pm.find("@mui/material", idx) == {"@mui/material"}
    assert pm.find("@cat-gen/material", idx) == set()
