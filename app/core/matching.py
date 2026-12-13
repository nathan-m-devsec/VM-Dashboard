"""Vendor and product name normalisation.

Feeds spell the same vendor five ways: "Red Hat", "redhat", "Red Hat, Inc.",
"redhat_enterprise_linux" in a CPE. Everything that compares names goes
through here so the estate and the advisories can meet.
"""
from __future__ import annotations

from functools import lru_cache

import re

_PUNCT = re.compile(r"[^a-z0-9]+")

# Package registries. These appear in the `vendor` column of GitHub advisories
# but are ecosystems, not companies.
ECOSYSTEMS = {
    "pip", "npm", "maven", "go", "rubygems", "nuget", "composer",
    "cargo", "pub", "hex", "swift", "actions",
}

# Suffixes that carry no identity.
_NOISE = {
    "inc", "inc.", "ltd", "limited", "corp", "corporation", "llc", "plc",
    "gmbh", "co", "company", "software", "technologies", "systems", "the",
}

# Canonical vendor names. Left side is the normalised token, right side is the
# name the estate uses. Extend this rather than sprinkling special cases.
VENDOR_CANON = {
    "redhat": "Red Hat",
    "red hat": "Red Hat",
    "redhatinc": "Red Hat",
    "microsoft": "Microsoft",
    "vmware": "VMware",
    "broadcom": "VMware",
    "papercut": "PaperCut",
    "papercutsoftware": "PaperCut",
    "apache": "Apache",
    "apachesoftwarefoundation": "Apache",
    "cisco": "Cisco",
    "oracle": "Oracle",
    "purestorage": "Pure Storage",
    "kubernetes": "Kubernetes",
    "jenkins": "Jenkins",
    "jenkinsproject": "Jenkins",
    "atlassian": "Atlassian",
    "veeam": "Veeam",
    "linux": "Linux",
    "canonical": "Canonical",
    "github": "GitHub",
    # Spelled as they are: CPE's lowercase "php" read "Php" on the KEV banner.
    "php": "PHP",
    # NVD's "nodejs" is the inventory's "Node.js" and "Node.js Foundation":
    # the installer's vendor field says either. Only the first matched, so 96
    # of 206 Node.js rows were invisible to every Node.js CVE.
    "nodejs": "Node.js",
    "nodejsfoundation": "Node.js",
    # LibreOffice's installer says "The Document Foundation"; NVD says
    # "libreoffice". Python's says "Python Software Foundation"
    # and is mapped row by row instead (confidence.python_interpreter).
    "documentfoundation": "LibreOffice",     # norm() drops "the"
}

# Product aliases -> the product string the estate stores.
PRODUCT_CANON = {
    "enterpriselinux": "Enterprise Linux",
    "redhatenterpriselinux": "Enterprise Linux",
    "rhel": "Enterprise Linux",
    "kernel": "Kernel",
    "linuxkernel": "Kernel",
    "windowsserver": "Windows Server",
    "windows": "Windows",
    "windows10": "Windows",
    "windows11": "Windows",
    "exchangeserver": "Exchange Server",
    "vcenterserver": "vCenter Server",
    "esxi": "ESXi",
    "vsphere": "vCenter Server",
    "tomcat": "Tomcat",
    "apachetomcat": "Tomcat",
    "httpserver": "HTTP Server",
    "papercutng": "NG/MF",
    "papercutmf": "NG/MF",
    "papercutngmf": "NG/MF",
    "iosxr": "IOS XR",
    "confluence": "Confluence",
    "jira": "Jira",
    "weblogicserver": "WebLogic Server",
    "mysql": "MySQL",
    "kubernetes": "Kubernetes",
    "jenkins": "Jenkins",
    # Spelled as they are: CPE's "macos" and "php" read "Macos" and "Php".
    "macos": "macOS",
    "php": "PHP",
    "openssl": "OpenSSL",
    "openssh": "OpenSSH",
    "sqlserver": "SQL Server",
    # One runtime: the LTS installer names itself so on one host.
    "nodejslts": "Node.js",

    # One browser under several names. The console reports Chromium Edge as
    # "Edge" on 725 hosts and "Microsoft Edge" on 9 more, with identical
    # version numbers, and products_match rejected the pair: "microsoftedge"
    # against "edge" is a suffix match at a 0.31 length ratio, under the 0.5
    # gate that keeps "edgeupdater" and "bigipedgeclient" out. So the same
    # browser got opposite verdicts on every Edge advisory depending on which
    # name that host happened to be recorded under.
    #
    # Canonicalised rather than loosened, because the ratio gate is doing real
    # work: MICROSOFT.MICROSOFTEDGEDEVTOOLSCLIENT (580 hosts) and BIG-IP Edge
    # Client are exactly what it exists to exclude, and both stay excluded.
    #
    # These map to their own browser and NEVER to each other. Chrome, Edge,
    # Brave and Opera share an engine, not a version line - that relationship
    # is CHROMIUM_FAMILY's, and it is judged on the major alone by
    # chromium_family_verdict. Collapsing them here would compare Edge's build
    # against Chrome's and call the difference a version gap.
    # Rapid7 check ids for products we track under another spelling. ".net"
    # normalises to "net", three characters, below MIN_MATCH_LEN - so it could
    # never match "microsoft-dot_net" however the gate was tuned.
    "microsoftdotnet": ".NET",
    "microsoftdotnetframework": ".NET Framework",
    "microsoftvscode": "Visual Studio Code",
    "microsoftedge": "Edge",
    "microsoftedgestable": "Edge",
    "edgechromium": "Edge",
    "googlechrome": "Chrome",
    "googlechromestable": "Chrome",
    "bravebrowser": "Brave",
    # Deliberately absent: "chromium" is its own browser on its own release
    # track, and "Google Chrome for Testing" is an automation build. Both stay
    # siblings rather than becoming Chrome.
}


# These five are pure functions of their arguments over a SMALL set of distinct
# strings - the estate holds ~9,000 product names and the advisories a few
# thousand more - and the resolver calls them an absurd number of times:
#
#     product_key      225,112,180 calls
#     norm             452,138,261 calls
#     re.sub           515,178,275 calls
#
# because evidence_for() filters every affected range against every matched
# asset's product, re-normalising the same handful of strings for each pair.
# Caching turns hundreds of millions of regex substitutions into a few thousand.
#
# Safe by construction: a cache on a pure function cannot change a verdict. The
# canon tables they read are module-level constants; if either ever became
# mutable at runtime these caches would have to go.
_CACHE = 200_000


@lru_cache(maxsize=_CACHE)
def norm(value: str | None) -> str:
    """Lowercase, strip punctuation and corporate noise words."""
    if not value:
        return ""
    tokens = _PUNCT.sub(" ", str(value).lower()).split()
    tokens = [t for t in tokens if t not in _NOISE]
    return "".join(tokens)


@lru_cache(maxsize=_CACHE)
def canon_vendor(value: str | None) -> str:
    n = norm(value)
    if not n:
        return ""
    return VENDOR_CANON.get(n, str(value).strip())


@lru_cache(maxsize=_CACHE)
def canon_product(value: str | None) -> str:
    n = norm(value)
    if not n:
        return ""
    return PRODUCT_CANON.get(n, str(value).strip())


@lru_cache(maxsize=_CACHE)
def vendor_key(value: str | None) -> str:
    """The key both sides of a vendor comparison are reduced to."""
    return norm(canon_vendor(value))


@lru_cache(maxsize=_CACHE)
def product_key(value: str | None) -> str:
    return norm(canon_product(value))


# Aliases that are ordinary words before they are companies.
#
# Word boundaries stop "AWS" matching "laws". They do nothing about an alias
# that IS a word: "monday" is anchored perfectly and still fires on every
# article that says an advisory landed on Monday. That put an Acme badge on
# "Adobe Patches Magento Zero-Day Exploited to Deploy Rust Backdoor", and an
# Acme-only filter is the worst place for a false match - the whole purpose of
# that filter is to narrow the page to what is actually ours.
#
# The bare word is not evidence and the qualified form is. Across everything
# collected here "monday" appeared once, as a weekday, and "monday.com" never;
# the vendor brands itself with the domain attached and the security press
# follows. Nothing real is given up by requiring it.
#
# alias -> the forms that DO count. An empty tuple is legal and means the alias
# never matches at all: an ordinary word with no qualified form worth keeping.
# Each entry below was decided by reading what it actually matched in the
# collected corpus, not by guessing which words look risky.
#
#   seq       70 matches, every one a code identifier: `prompt_to_seq()`,
#             `new->seq`, `sctp_assocs_seq_show()`, `nft_gc_seq_end`. An
#             underscore is a word boundary, so kernel source reads as prose
#             here. Five Linux kernel CVEs were ACTIONED and routed to a team
#             on the strength of it - SEQ is tier 2, and a tier 2 supplier
#             named in a severe item interrupts someone. `datalust` and
#             `structured logs` stay live and name the supplier properly.
#   eclipse   11 matches: a ransomware leak site called Eclipse, a researcher
#             handle ("Chaotic Eclipse", "Nightmare Eclipse"), and Eclipse
#             Theia and aeriOS - Foundation software, but not the STS IDE this
#             watchlist actually tracks. `spring tool suite` stays live.
#   falcon    Both true matches read "CrowdStrike Falcon" in full, and the
#             `crowdstrike` alias already catches those. Bare, it added a
#             ransomware leak site called falcon and `falcon_lsm_serviceable`
#             in a kernel taint list.
#   cascade   Both matches are the English verb - "outages may cascade across
#             interconnected systems".
#   atlas     Its one match is "MongoDB Atlas", a product name, not the
#             supplier.
#   lucid     No matches yet, and none possible worth keeping: `lucidchart`
#             and `lucid chart` name the product exactly, so the bare adjective
#             can only ever cost.
#
# NOT listed, and deliberately: `ftd` matches 228 times and every one is a
# genuine Cisco Firepower Threat Defense advisory. `kics` matches once, in
# "the open-source security scanners Trivy and Checkmarx KICS" - a true hit.
# Frequency is not the test; what the words turned out to mean is.
QUALIFIED_ALIASES: dict[str, tuple[str, ...]] = {
    "monday": ("monday.com",),
    "eclipse": ("eclipse sts", "eclipse foundation"),
    "falcon": ("crowdstrike falcon", "falcon sensor"),
    "seq": (),
    "cascade": (),
    "atlas": (),
    "lucid": (),
}

# Suppliers this board CANNOT watch by name, and the reason for each.
#
# Every alias they have is an ordinary English word, and no distinctive form
# was available to qualify it with. Banning the alias stopped a recurring false
# positive and cost the supplier entirely: these two are not quiet, they are
# unwatchable, and the difference matters because "quiet" reads as reassurance.
#
# ACCEPTED 2026-09-09, deliberately and with the cost understood. Reviewed with
# the estate owner, who did not have a distinctive string to hand. This is a
# recorded decision, not an outstanding task - which is why it is surfaced on
# the supply-chain page as its own state rather than hidden here. A blind spot
# nobody can see is indistinguishable from an oversight.
#
# To close one: add a domain or trading name to QUALIFIED_ALIASES above, e.g.
#   "atlas": ("atlas-it.example.com", "atlas it services"),
# and delete the entry here. The test suite checks the two stay in step.
ACCEPTED_BLIND_SPOTS: dict[str, str] = {
    "Atlas": (
        "The short alias 'atlas' also appears in MongoDB Atlas advisories. "
        "An incident would not be caught by name without a qualified supplier alias."
    ),
    "Cascade": (
        "Tier 3 strategy-planning SaaS. Its only alias is the English verb: "
        "\"outages may cascade across interconnected systems\". An incident at "
        "Cascade would not be caught by name."
    ),
}

# Kept as a set for the callers that only need membership.
UNMATCHABLE_PENDING_A_REAL_ALIAS = frozenset(ACCEPTED_BLIND_SPOTS)

# Supplier aliases too broad to name one supplier. Office 365
# carried "microsoft", so every Patch Tuesday item, every Defender note and
# every Azure advisory counted as a match: 10,275 of them, a permanent "Feed
# match". The supplier is still watched by its product names ("microsoft 365",
# "m365", "o365"). Dropped only from SUPPLIER aliases: the estate check, which
# names vendors and rightly matches "Microsoft", does not read this.
GENERIC_SUPPLIER_ALIASES = frozenset({"microsoft"})

# A supplier's name inside the name of one of its products says nothing about
# the supplier as a sub-processor. Google is on the watchlist for Cloud and
# Workspace; "Use after free in V8 in Google Chrome" is a browser CVE, and 1,040
# such items made Google "named often" every month (2,371 of the
# mentions were "Google Chrome", 139 "Google Android"). The phrases are removed
# before the name is looked for, so an item that also says "Google Cloud" or
# just "Google" elsewhere still matches. Browser and phone CVEs reach the board
# through the vendor-advisory lane, not this one.
PRODUCT_NOT_SUPPLIER: dict[str, tuple[str, ...]] = {
    "google": ("google chrome", "google android", "google chromium"),
}


def supplier_aliases(name: str, aliases) -> list[str]:
    """A watchlist supplier's name and aliases, minus the generic ones -- unless
    the generic word IS the supplier's name."""
    out = [name]
    for a in aliases or []:
        if a.strip().lower() in GENERIC_SUPPLIER_ALIASES and a.strip().lower() != name.strip().lower():
            continue
        out.append(a)
    return out


def _whole_word(needle: str, hay: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", hay) is not None


def alias_hits(text: str, aliases: list[str]) -> str | None:
    """Return the first alias that appears in `text` as a whole word.

    Substring matching would let "AWS" match "laws" and put a vendor on the
    board for nothing, so every alias is anchored to word boundaries.

    An alias listed in QUALIFIED_ALIASES is matched only in its qualified form,
    and the form is what gets returned - so the reason string reads "matched on
    'monday.com'", which is the evidence a reader can check, rather than a
    company name the article never used.

    One definition for every caller. The collector records vendor matches with
    it, both watchlist gates read it, and the estate check shares it; a guard
    that lived in only one of them would let the board contradict itself about
    whether an item names a supplier.
    """
    if not text:
        return None
    hay = text.lower()
    for alias in aliases:
        a = alias.strip().lower()
        if len(a) < 3:
            continue
        forms = QUALIFIED_ALIASES.get(a)
        if forms is not None:
            for form in forms:
                if _whole_word(form, hay):
                    return form
            continue
        look = hay
        for phrase in PRODUCT_NOT_SUPPLIER.get(a, ()):
            look = look.replace(phrase, " ")
        if _whole_word(a, look):
            return alias.strip()
    return None


def _first_at(needle: str, hay: str) -> int | None:
    m = re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", hay)
    return m.start() if m else None


def alias_earliest(text: str, aliases: list[str]) -> str | None:
    """Like alias_hits, but the alias named EARLIEST in the text wins.

    alias_hits returns the first alias in list order, and the estate list is
    alphabetical: "Linux Kernel TCP Flaw ... Affects Ubuntu, Red Hat" was
    tagged "estate runs Anthropic" because the article's third sentence
    mentions Anthropic's AI writing the exploit. The text is
    title first, so the earliest name is the one the headline is about.
    """
    if not text:
        return None
    hay = text.lower()
    best: tuple[int, str] | None = None
    for alias in aliases:
        a = alias.strip().lower()
        if len(a) < 3:
            continue
        forms = QUALIFIED_ALIASES.get(a)
        for form, out in ([(f, f) for f in forms] if forms is not None else [(a, alias.strip())]):
            at = _first_at(form, hay)
            if at is not None and (best is None or at < best[0]):
                best = (at, out)
    return best[1] if best else None


# Two product names refer to the same thing only when one is a PREFIX or
# SUFFIX of the other and they are of comparable length. Arbitrary substring
# containment is too loose: "windowsapp" sits inside "windowsprintdialog", which
# put a Microsoft Remote Desktop CVE onto 627 hosts running a print dialog.
MIN_MATCH_LEN = 5
MIN_MATCH_RATIO = 0.5

# A product's other DELIVERIES are other products. "outlook web" is Outlook on
# the web, a page Exchange serves; the "Outlook" the inventory holds is the
# desktop client, versioned 16.x. The prefix rule matched them at a 0.7 length
# ratio, so CVE-2026-96951 - a Windows Shell flaw whose NVD record also names
# outlook_web:- - was filed under Outlook, its 35 Outlook hosts read
# vulnerable, and the drawer measured them against a Windows Server 2016 build.
# Names that differ only by one of these words are the hosted or
# mobile edition, which no host here installs. "server", "client" and "app"
# are not on the list: "enterprise linux server" IS Enterprise Linux and
# "GlobalProtect App" IS globalprotect. Mozilla's phone browsers too: "firefox
# focus" is Firefox Focus for Android, and CVE-2023-25743, which "only affects
# Firefox Focus for Android", read vulnerable on 36 desktop Firefox hosts.
DELIVERY_QUALIFIERS = frozenset({"web", "webapp", "webapps", "online", "mobile",
                                 "focus", "forios", "forandroid", "ios", "android"})

# A product's Copilot is another product. NVD's "microsoft 365" is Microsoft
# 365 for Mac; "Microsoft 365 Copilot" in the inventory is the Copilot app,
# versioned 19.x. The prefix rule took one for the other, so 43 Office flaws
# filed under Office Online Server that also name Microsoft 365 compared 291
# Copilot installs with Office Online Server's fix (16.0.10417), found every
# one past it, and left out 17 hosts Rapid7 reports them on.
# "365 copilot" still matches the app: that is a suffix, not this tail.
COMPANION_PRODUCTS = frozenset({"copilot"})

# An operating system's name followed by anything but a release or an edition
# is one of its APPLICATIONS. The prefix rule matched "windows" (Windows 10's
# key) to "Windows Notepad" at exactly the 0.5 ratio, "windows me" to "Windows
# Media Player" and "android" to "Android Studio": PrintDemon (CVE-2020-1048,
# KEV) read vulnerable on 222 hosts that were all Notepad rows, Windows 95's
# share-password flaw on 677 Media Player rows, and 176 Android kernel/modem
# findings on two Android Studio installs.
_OS_KEY = re.compile(r"(windows|android|macos|ipados|chromeos)"
                     r"(\d\w*|server\w*|me|xp|vista|nt\w*|rt\w*)?")
_OS_TAIL = re.compile(r"(\d|server|enterprise|pro|professional|home|education|datacenter|"
                      r"standard|ltsc|ltsb|iot|embedded|xp|vista|me$|nt|rt|core|workstation|x$|"
                      r"tahoe|sequoia|sonoma|ventura|monterey|bigsur|catalina|mojave|"
                      r"edition|x64|x86|arm|sp\d)")
# The WHOLE tail must be one of those. Matching only its start let "Windows
# 11 SDK" through on its "11"; no estate name
# reads differently under the stricter rule.
_OS_TAIL_FULL = re.compile(r"(?:" + _OS_TAIL.pattern + r"|h[12]|version)+")


@lru_cache(maxsize=_CACHE)
def products_match(a: str | None, b: str | None) -> bool:
    """Do two product keys name the same product?

    Used by BOTH the collector (deciding what to keep) and the resolver
    (deciding what a CVE touches). They must agree - when they drifted apart,
    the collector correctly rejected a match that the resolver then made anyway.
    """
    ak, bk = product_key(a), product_key(b)
    if not ak or not bk:
        return False
    if ak == bk:
        return True
    if len(ak) < MIN_MATCH_LEN or len(bk) < MIN_MATCH_LEN:
        return False

    short, long = (ak, bk) if len(ak) <= len(bk) else (bk, ak)
    if len(short) / len(long) < MIN_MATCH_RATIO:
        return False
    # Prefix or suffix only. "log4j" -> "log4jcore" and "tomcat" ->
    # "apachetomcat" are the same product; a match in the middle is not.
    if long.startswith(short):
        tail = long[len(short):]
        if _OS_KEY.fullmatch(short) and not _OS_TAIL_FULL.fullmatch(tail):
            return False            # "Windows Notepad" is not Windows
        # "Microsoft 365 Copilot Chat" as much as "Microsoft 365 Copilot".
        return tail not in DELIVERY_QUALIFIERS and not tail.startswith(tuple(COMPANION_PRODUCTS))
    # An operating system at the END of a name is what the product runs on:
    # "NVM for Windows" is not Windows.
    return long.endswith(short) and not _OS_KEY.fullmatch(short)


# A versioned or split package of a product spelled its own way: Ubuntu's
# "php8.2" read "Php8.2" and "php8.3-cli" "Php8.3-Cli". Only a
# canon entry that respells its own key (PHP, MySQL, macOS) - never an alias
# such as rhel -> Enterprise Linux.
_LEADING_WORD = re.compile(r"[a-z]+(?=[\d.\-])")


def _respell_leading(lower: str, titled: str) -> str:
    m = _LEADING_WORD.match(lower)
    spelled = PRODUCT_CANON.get(m.group(0)) if m else None
    if (spelled and len(spelled) == len(m.group(0)) and norm(spelled) == m.group(0)
            and spelled != m.group(0).title()):
        return spelled + titled[len(spelled):]
    return titled


# Words title-casing gets wrong anywhere in a name. NVD files ".net" and
# "asp.net core" lowercase, and 25 CVEs read "Microsoft .Net".
# The rest are the words of every name on the board that read wrong the same
# way ("Oracle Mysql Server", "Paloaltonetworks Pan-Os", "Microsoft Entra Id").
# Display only: matching compares normalised keys, which spelling cannot change.
_WORD_SPELLING = {
    ".net": ".NET", "asp.net": "ASP.NET",
    "ai": "AI", "anyconnect": "AnyConnect", "asa": "ASA", "aws": "AWS", "bi": "BI", "coldfusion": "ColdFusion",
    "crm": "CRM", "cs": "CS", "cyclecloud": "CycleCloud", "dba": "DBA", "devops": "DevOps",
    "documentdb": "DocumentDB", "enterpriseone": "EnterpriseOne", "ffmpeg": "FFmpeg", "fin": "FIN",
    "github": "GitHub", "globalprotect": "GlobalProtect", "goldengate": "GoldenGate", "graalvm": "GraalVM",
    "graphql": "GraphQL", "hcm": "HCM", "hdinsight": "HDInsight", "hevc": "HEVC", "id": "ID", "idea": "IDEA",
    "insightconnect": "InsightConnect", "intellij": "IntelliJ", "ios": "iOS", "ipad": "iPad", "ipados": "iPadOS",
    "irecruitment": "iRecruitment", "istore": "iStore", "isupplier": "iSupplier", "isupport": "iSupport",
    "jd": "JD", "jdeveloper": "JDeveloper", "jdk": "JDK", "jetbrains": "JetBrains", "jq": "jq",
    "jqlang": "jqlang", "jre": "JRE", "libxml2": "libxml2", "mcad": "MCAD", "mcp": "MCP", "mongodb": "MongoDB",
    "mysql": "MySQL", "netscaler": "NetScaler", "openoffice": "OpenOffice", "openshift": "OpenShift",
    "openvpn": "OpenVPN", "os": "OS", "paloaltonetworks": "Palo Alto Networks", "pan-os": "PAN-OS",
    "peoplesoft": "PeopleSoft", "peopletools": "PeopleTools", "plm": "PLM", "powershell": "PowerShell",
    "pt": "PT", "rabbitmq": "RabbitMQ", "rarlab": "RARLAB", "sannav": "SANnav", "scm": "SCM", "sd-wan": "SD-WAN",
    "sdk": "SDK", "sharepoint": "SharePoint", "soa": "SOA", "sonicwall": "SonicWall", "sql": "SQL",
    "suse": "SUSE", "timesten": "TimesTen", "virtualbox": "VirtualBox", "vm": "VM", "webcenter": "WebCenter",
    "winrar": "WinRAR", "xe": "XE", "zfs": "ZFS",
    "cli": "CLI", "ndb": "NDB", "odbc": "ODBC", "pycharm": "PyCharm", "skywalking": "SkyWalking", "sma": "SMA",
    "sonicos": "SonicOS", "teamcity": "TeamCity", "youtrack": "YouTrack",
    # CPE vendor and product names run together (otherwise
    # "Rubyonrails Rails", "Solarwinds", "Checkpoint").
    "beyondtrust": "BeyondTrust", "checkpoint": "Check Point", "freeswitch": "FreeSWITCH",
    "gpustack": "GPUStack", "mantisbt": "MantisBT", "mlflow": "MLflow", "onlyoffice": "ONLYOFFICE",
    "rubyonrails": "Ruby on Rails", "saltstack": "SaltStack", "snakeyaml": "SnakeYAML",
    "solarwinds": "SolarWinds", "stellarwp": "StellarWP", "templateinvaders": "TemplateInvaders",
    "woocommerce": "WooCommerce", "wordpress": "WordPress",
}
# CPE "vendors" that are only a project's wrapper: the product name says it all.
_WRAPPER_VENDORS = {"lfprojects", "djangoproject", "openwebanalytics", "klogserver"}
# Where one vendor spells a word its own way: Cisco's IOS is not Apple's iOS.
_VENDOR_WORDS = {"cisco": {"ios": "IOS"}}
# Fortinet's products are "Forti" and a name: FortiClient, FortiProxy, FortiSIEM.
_FORTI = {"adc": "ADC", "ap": "AP", "clientems": "ClientEMS", "ddos": "DDoS", "dlp": "DLP", "edr": "EDR",
          "nac": "NAC", "os": "OS", "siem": "SIEM", "soar": "SOAR", "wlm": "WLM"}


def _respell_word(word: str, vendor: str = "") -> str:
    low = word.lower()
    spelled = _VENDOR_WORDS.get(vendor, {}).get(low) or _WORD_SPELLING.get(low)
    if spelled:
        return spelled
    if low.startswith("forti") and len(low) > 5 and low != "fortinet" and word[1:] == low[1:]:
        rest = low[5:]
        return "Forti" + _FORTI.get(rest, rest.capitalize())
    return word


def _respell_words(titled: str, vendor: str = "") -> str:
    return " ".join(_respell_word(w, vendor) for w in titled.split(" "))


# Vendors whose products are a distribution's packages, as the inventory and
# the distribution feeds name them.
PACKAGE_VENDORS = {"linux", "ubuntu", "debian"}


def display_name(vendor: str | None, product: str | None) -> str:
    """A readable "Vendor Product" label.

    CPE strings arrive lowercased and often repeat the vendor inside the
    product ("papercut" + "papercut ng"), which reads badly on a wall meant to
    be legible at ten feet.
    """
    # Package ecosystems are not vendors, and package names are lowercase by
    # convention - title-casing "litellm" into "Litellm" makes it wrong.
    if vendor and vendor.strip().lower() in ECOSYSTEMS:
        eco = vendor.strip().lower()
        return f"{eco} · {product.strip()}" if product else eco

    v = canon_vendor(vendor) if vendor else ""
    p = canon_product(product) if product else ""

    if v and p and norm(v) and norm(v) in norm(p):
        p = p[len(v):].strip(" -/") if p.lower().startswith(v.lower()) else p

    # Title-case only what arrives all lowercase (CPE names). A name with its
    # own capitals is the estate's spelling: ".NET" read ".Net".
    vkey = norm(v)
    if v and v == v.lower():
        v = _respell_words(v.title(), vkey)
    if p and p == p.lower():
        # A distribution's package keeps the name it ships under, as an
        # ecosystem's does: "Linux Openssl" and "Linux Sssd-Client" are names
        # nobody uses. Only a word spelled its own way changes:
        # php8.2 reads PHP8.2, openssl-libs OpenSSL-libs.
        if norm(v) in PACKAGE_VENDORS and not any(ch.isspace() for ch in p):
            p = _respell_leading(p, p)
        else:
            p = _respell_words(_respell_leading(p, p.title()), vkey)

    # A vendor that is the product's own name over again: "Djangoproject Django",
    # "Snakeyaml Project Snakeyaml", "Ruby on Rails Rails".
    flat = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())  # noqa: E731
    if v and p:
        fv, fp = flat(v), flat(p)
        if vkey in _WRAPPER_VENDORS or (len(fp) >= 4 and (fv.replace("project", "") == fp
                                                          or fv.endswith(fp))):
            # Keep whichever names it: "Ruby on Rails" (vendor ends in the
            # product), else the product ("Django", "SnakeYAML").
            if v.lower().endswith(p.lower()) and vkey not in _WRAPPER_VENDORS:
                p = ""
            else:
                v = ""
    p = p.replace("_", " ") if p else p
    label = " ".join(x for x in (v, p) if x).strip()
    return label


def product_line(vendor: str | None, product: str | None, ranges: list | None) -> str | None:
    """The product line a CVE's ranges span, where they name several of one.

    NVD files a CVE under its first configuration and lists the rest after it:
    a Windows flaw reaching 1607 to Server 2025 read "Microsoft Windows 10
    1607" over Server 2019 hosts, and a SQL Server one "SQL Server 2016" over
    2019 and 2022. Several products of one line read as the line,
    in the filing's own spelling. Only the filed product's line counts: a
    product beside it with another first word is a different product, not the
    end of the line - CVE-2026-96951 lists Outlook Web beside thirteen Windows
    releases and still read "Windows 10 1607". Excel beside Office is no line
    at all and stays "Microsoft Excel"."""
    if not product or not ranges:
        return None
    v = vendor_key(vendor)
    filed = str(product).strip()
    if not filed:
        return None
    first = filed.lower().split()[0]
    names = {filed.lower()} | {
        str(r.get("product") or "").strip().lower() for r in ranges
        if isinstance(r, dict) and vendor_key(r.get("vendor") or vendor) == v}
    names = {n for n in names if n.split() and n.split()[0] == first}
    if len(names) < 2:
        return None
    common = 0
    for words in zip(*(n.split() for n in names)):
        if len(set(words)) > 1:
            break
        common += 1
    if not common or common == len(filed.split()):
        return None
    return display_name(vendor, " ".join(filed.split()[:common])) or None


def clean_summary(text: str | None) -> str:
    """First readable sentence of an advisory description.

    GitHub advisories are Markdown - headings, bullets and hard line breaks all
    arrive intact and look like corruption once rendered as a plain title.
    """
    if not text:
        return ""
    body = re.sub(r"^\s*#{1,6}\s*", "", str(text).strip())
    body = re.sub(r"[`*_>]+", "", body)
    body = re.sub(r"\s+", " ", body).strip()
    # NVD's opener on every Linux kernel CVE says nothing about the flaw.
    body = re.sub(r"^In the Linux kernel, the following vulnerability has been resolved:\s*", "",
                  body, flags=re.IGNORECASE)
    # Drop a leading section heading like "Impact" or "Summary".
    body = re.sub(r"^(impact|summary|details|description|overview)[:.\s-]*", "", body,
                  flags=re.IGNORECASE)
    sentence = re.split(r"(?<=[.!?])\s+", body, maxsplit=1)[0]
    return sentence.strip()


def shorten(text: str | None, limit: int) -> str:
    """`text` cut to at most `limit` characters at a word boundary, ending in
    "…" when anything was cut (titles were sliced mid-word with
    no sign that more existed)."""
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(t) <= limit:
        return t
    cut = t.rfind(" ", 0, limit)
    if cut < limit * 0.6:
        cut = limit - 1
    return t[:cut].rstrip(" ,;:.-–—(") + "…"


def strip_leading_product(sentence: str, product: str) -> str:
    """Drop a repeated product name from the front of an advisory sentence.

    Only when what remains still reads as a sentence. Blindly cutting the
    prefix turns "Apache Tomcat contains a flaw" into "contains a flaw", which
    is worse than the repetition it was meant to fix.
    """
    if not sentence or not product:
        return sentence
    if not sentence.lower().startswith(product.lower()):
        return sentence
    # Only a whole name: "Apache Log4j" is not the front of "Apache Log4j2
    # 2.0-beta9", which read "Log4J: 2 2.0-beta9 through..." on the Wall.
    if sentence[len(product):len(product) + 1].isalnum():
        return sentence
    rest = sentence[len(product):].lstrip(" :—-")
    if not rest:
        return sentence
    # A remainder starting mid-clause is a fragment, not a sentence.
    if rest[:1].islower():
        return sentence
    return rest


# CPE 2.3 escapes punctuation with a backslash: notepad\+\+, proset\/wireless.
# Left in, 84 CVEs were filed and shown under names like "notepad\+\+".
# An escaped colon would also split a field in two, so the
# split below respects escapes.
_CPE_COLON = re.compile(r"(?<!\\):")


def cpe_unescape(text: str | None) -> str:
    """"notepad\\+\\+" -> "notepad++"."""
    return re.sub(r"\\(.)", r"\1", str(text or ""))


def split_cpe(cpe: str) -> tuple[str, str, str | None]:
    """Pull vendor, product and version out of a CPE 2.3 URI."""
    parts = _CPE_COLON.split(cpe)
    if len(parts) < 6 or not cpe.startswith("cpe:2.3"):
        return "", "", None
    vendor = cpe_unescape(parts[3]).replace("_", " ")
    product = cpe_unescape(parts[4]).replace("_", " ")
    version = parts[5]
    if version in ("*", "-", ""):
        version = None
    return vendor, product, version

# ------------------------------------------------------------- target_sw
#
# CPE 2.3 field 10 names the platform the affected software runs ON:
#
#   cpe:2.3:a:microsoft:edge:-:*:*:*:*:android:*:*
#
# That is Microsoft Edge FOR ANDROID, and the board was reading it as Microsoft
# Edge. CVE-2026-62828 - an Android-only input-validation bug - was marked
# vulnerable on 604 corporate and 146 product-plane Windows desktops, because
# split_cpe reads fields 3, 4 and 5 and the collector discarded the rest.
#
# Only OS-family values are interpreted. target_sw is also used for application
# platforms - "wordpress", "drupal", "node.js" - and this board has no way to
# place a host on those, so they are left alone rather than guessed at. An
# explicit table, in the style of PRODUCT_CANON: if it is wrong it is wrong
# visibly, on one line someone can correct.
TARGET_SW_OS = {
    "android": ("android",),
    "ios": ("ios", "iphone", "ipad"),
    "iphone_os": ("ios", "iphone"),
    "ipados": ("ipados", "ipad"),
    "windows": ("windows",),
    "linux": ("linux",),
    "macos": ("mac os", "macos"),
    "mac_os": ("mac os", "macos"),
    "mac_os_x": ("mac os", "macos"),
}
# The phone platforms. A desktop install can never BE "365 Copilot for
# Android", so a CVE that names a product ONLY on one of these says nothing
# about the desktop build. CVE-2026-50387 - a Windows GDI flaw - lists twenty
# Windows builds and one versionless 365 Copilot-for-Android entry; it was filed
# under 365 Copilot, so its finding described the Windows servers Rapid7 reports
# it on as "Microsoft 365 Copilot hosts" and held 181 Copilot desktop installs
# as "version unknown" for a flaw in Windows GDI.
#
# Phones only, on purpose. An Office-for-Mac entry on a CVE that also hits
# Office on Windows under other product names must NOT clear the Windows
# install - that would trade a false positive for a false negative.
MOBILE_TARGET_SW = frozenset({"android", "ios", "iphone_os", "ipados"})


def mobile_only(ranges) -> bool:
    """True when there are ranges and every one is scoped to a phone platform."""
    rs = list(ranges or [])
    return bool(rs) and all((r.get("target_sw") or "") in MOBILE_TARGET_SW for r in rs)


def scoped_and_versionless(ranges) -> bool:
    """Every range names one operating system and none bounds a version.

    "cpe:...:microsoft:365:-:...:macos" - Microsoft 365 for Mac, every version.
    Fine to compare a Mac against; no product to FILE a CVE under while another
    product the advisory names carries a fix: CVE-2026-50387, a Windows GDI
    flaw, gained one and was re-filed under "Microsoft 365".

    Scoped alone is not enough: "Windows App" for Windows, with its own fixed
    builds, is the vulnerable product of its CVEs.
    """
    rs = list(ranges or [])
    return bool(rs) and all(
        (r.get("target_sw") or "") in TARGET_SW_OS
        and not any(r.get(k) for k in ("end_excluding", "end_including",
                                        "start_including", "start_excluding"))
        for r in rs)


# Values seen in the corpus and deliberately NOT interpreted: rust,
# visual_studio_code, universal, _azure, linux_kernel. None of them is an OS
# this board can place a host on, and guessing would be worse than the current
# behaviour of letting the range apply.


def cpe_target_sw(criteria: str) -> str | None:
    """The platform a CPE targets, or None when it targets anything."""
    parts = criteria.split(":")
    if len(parts) < 11:
        return None
    field = parts[10].strip().lower()
    return None if field in ("*", "-", "") else field


def target_sw_ok(os_release: str | None, target_sw: str | None) -> bool:
    """Does this host run the platform the range targets?

    True when the range targets nothing in particular, or names something
    outside TARGET_SW_OS that we cannot place a host on either way.

    A host we cannot place at all answers False, which is the same rule
    _platform_ok applies to distro streams: judging a host against a platform
    we could not confirm it runs is how a false positive gets made, and "no
    evidence" resolves to an unknown rather than to a verdict.
    """
    if not target_sw:
        return True
    tokens = TARGET_SW_OS.get(target_sw)
    if tokens is None:
        return True
    haystack = (os_release or "").lower()
    if not haystack:
        return False
    return any(token in haystack for token in tokens)


# ---------------------------------------------------------------- chromium
#
# Chrome, Edge, Brave and Opera are the same engine, and NVD records a shared
# Chromium CVE against google/chrome alone. Rapid7 raises the same CVE id
# separately for Edge, so 733 Edge hosts were carrying Chromium exposures the
# board never showed.
#
# An ALLOWLIST of exact names, never a substring match on "edge" or "chrome".
# The estate is full of things that would otherwise be swept in and are not
# browsers at all:
#   Microsoft.MicrosoftEdgeDevToolsClient   589 hosts - devtools
#   Microsoft.MicrosoftEdge 44.x              1 host  - legacy EdgeHTML engine
#   BIG-IP Edge Client                       10 hosts - an F5 VPN client
#   EdgeUpdater, Chrome Web Store Payments, Widevine, LastPass for Chrome...
#
# Vivaldi is deliberately absent: it numbers itself 8.1.x rather than tracking
# the Chromium major, so comparing it against a Chromium major would read 8 as
# hopelessly out of date and mark every Vivaldi host vulnerable to everything.
# Post-canon keys first; the raw variants are kept so membership survives if a
# PRODUCT_CANON entry is ever removed. Both spellings answering True is the
# safe direction - this set only ever WIDENS what a sibling advisory reaches,
# and chromium_family_verdict still has to find a version below the fix.
CHROMIUM_FAMILY = {
    "chrome", "googlechrome", "googlechromestable", "chromium",
    "edge", "microsoftedge", "microsoftedgestable", "edgechromium",
    "brave", "bravebrowser", "opera",
}


def is_chromium_family(product: str | None) -> bool:
    """Exact-name membership of the Chromium browser family."""
    return product_key(product) in CHROMIUM_FAMILY if product else False


# The engine itself. Its advisories reach the whole family; an advisory for
# one family browser alone (Microsoft's own Edge CVEs) reaches that browser.
CHROMIUM_ENGINE = {"chrome", "googlechrome", "googlechromestable", "chromium"}


def is_chromium_engine(product: str | None) -> bool:
    return product_key(product) in CHROMIUM_ENGINE if product else False



# ------------------------------------------------------- embedded runtimes
#
# Rapid7's software inventory lists what a package manager installed. Its
# vulnerability checks additionally scan the disk, and for Java they keep
# finding runtimes the inventory never reports:
#
#   .../JetBrains/Toolbox/apps/datagrip/.../jbr/lib/jrt-fs.jar  -> JRE 11.0.9.1
#   .../JetBrains/Toolbox/apps/AndroidStudio/.../jre/...        -> JRE 11.0.10
#   /usr/local/logicmonitor/agent                               -> bundled JRE
#   C:\Program Files\Java\jdk-17\bin\java.dll               -> by file
#
# Every jre proof sampled pointed at one of these. A host whose VISIBLE Java is
# patched can still be running an old one bundled inside an application, so for
# these products "no vulnerable build found" is not evidence of absence - the
# inventory simply does not enumerate them.
EMBEDDED_RUNTIME_PRODUCTS = {
    "jre", "jdk", "java", "javase", "javase", "openjdk", "graalvm",
    "javaruntimeenvironment", "javasedevelopmentkit",
}


def is_embedded_runtime(product: str | None) -> bool:
    """A product that ships bundled inside other applications."""
    return product_key(product) in EMBEDDED_RUNTIME_PRODUCTS if product else False


# ------------------------------------------------------ Java distributions
#
# Temurin (Eclipse Adoptium) and Azul are builds of OpenJDK, the code Oracle's
# Java SE is built from, and they carry Java SE's own version numbers. NVD
# files Java SE CVEs under Oracle's JRE or JDK. Normalize supported builds to
# Java SE at their reported version so NVD ranges can also match those builds.
# Keep the fallback limited to Eclipse Adoptium and Azul. An installer record
# alone may be stale and cannot establish that Java is still installed.
JAVA_BUILD_VENDORS = frozenset({"eclipseadoptium", "azul"})
JAVA_LTS = frozenset({8, 11, 17, 21, 25})

# Oracle's own components that the OpenJDK builds do not ship. A CVE in one
# of them says nothing about Temurin's Java 8.
_ORACLE_ONLY_COMPONENT = re.compile(
    r"component:\s*(?:JavaFX|Deployment|Install(?:ation|er)?|Java Mission Control|"
    r"Windows DLL|Advanced Management Console|Java Web Start)\s*\)", re.I)

# A Linux distribution's own OpenJDK package, as the advisories name it:
# "java-17-amazon-corretto" (ALAS), "openjdk-25-crac" (Ubuntu), "Java 11
# Openjdk Headless" (Red Hat).
_JAVA_PACKAGE = re.compile(r"\bcorretto\b|openjdk|^java-\d+-", re.I)

_NOT_A_RUNTIME = re.compile(r"javafx|openjfx|launcher|mission control", re.I)


def is_java_package(product: str | None) -> bool:
    """A distribution's OpenJDK package named by an advisory."""
    return bool(product) and bool(_JAVA_PACKAGE.search(str(product)))


def openjdk_component(description: str | None) -> bool:
    """Does this Java CVE touch code the OpenJDK builds ship? Unknown is yes:
    almost every Java SE component (Hotspot, Libraries, Networking...) is
    OpenJDK's."""
    return not _ORACLE_ONLY_COMPONENT.search(str(description or ""))


def _java_version(value: str, parts: int = 4) -> str | None:
    """A version on Java SE's own scheme, as NVD's jre ranges write it.

    1.8.0.462 as it is, 17.0.20.1 as it is. Azul's JRE rows mostly carry
    Zulu's build number instead (11.80.21, 27.30.109): not a Java SE
    version, so None."""
    v = str(value or "").strip()
    m = re.match(r"^1\.([5-8])\.0[._](\d+)", v)
    if m:
        return f"1.{m.group(1)}.0.{int(m.group(2))}"
    m = re.match(r"^(\d{1,2})((?:\.\d+)*)$", v)
    if not m or int(m.group(1)) < 9:
        return None
    rest = [int(x) for x in m.group(2).split(".")[1:]]
    if rest and rest[0] != 0:
        return None
    return ".".join(str(x) for x in [int(m.group(1)), *rest][:parts])


def java_build_version(vendor: str | None, product: str | None, version: str | None) -> str | None:
    """The Java SE version a Temurin or Azul install is (JAVA_BUILD_VENDORS),
    else None.

    The "JRE" row carries it in the version column. A named install carries
    it in the NAME - its version column appends the build: "Eclipse Temurin
    JDK with Hotspot 17.0.16+8 (x64)" is 17.0.16.8 there."""
    if vendor_key(vendor) not in JAVA_BUILD_VENDORS:
        return None
    name = str(product or "").strip()
    if not name or _NOT_A_RUNTIME.search(name):
        return None
    if product_key(name) in ("jre", "jdk"):
        return _java_version(str(version or ""))
    m = re.search(r"Hotspot 8u(\d+)\b", name, re.I)
    if m:
        return f"1.8.0.{int(m.group(1))}"
    m = re.search(r"Hotspot (\d+(?:\.\d+){0,3})\+", name, re.I)
    return _java_version(m.group(1)) if m else None


# --------------------------------------------------------- edition years
#
# Microsoft names Office by release year in the CPE VERSION field:
#   cpe:2.3:a:microsoft:office:2016:*
# The estate puts the year in the PRODUCT name and uses a build number for the
# version - "Office 2016" at 16.0.4266.1001. Comparing 16.0.4266.1001 against
# "2016" is not a version comparison at all, and it answered "not affected"
# every time.
_EDITION_YEAR = re.compile(r"\b(?:19|20)\d{2}\b")


def edition_year(product: str | None) -> int | None:
    """The release year named in a product: "Office 2016" -> 2016."""
    if not product:
        return None
    match = _EDITION_YEAR.search(product)
    if not match:
        return None
    year = int(match.group(0))
    return year if 1990 <= year <= 2035 else None


# ------------------------------------------------------ windows channels
#
# The estate reports a Windows OS by its release channel - 1607, 1809, 21H2,
# 24H2 - while NVD bounds Windows CVEs by OS BUILD, 10.0.14393.8868. Those
# Numeric channels are YYMM and only ever ran to 2004 before the switch to
# 20H2, so 2016 and 2019 and 2023 stay out - those are Office and ColdFusion
# edition years, and swallowing them here would break both.
# are different numbering systems: comparing 1607 against 10.0.14393.8868
# said 1607 was the larger number and answered CONFIRMED_ABSENT for 1,243
# hosts. Knowing the channel tells us WHICH Windows a host runs, never which
# revision, so a build-bounded advisory is undecidable against it.
_WINDOWS_CHANNEL = re.compile(r"^(?:1[5-9]\d\d|200\d|\d\dH[12])$", re.IGNORECASE)


def is_windows_channel(version: str | None) -> bool:
    """1607, 1809, 2004, 21H2, 24H2 - a release channel, not a build."""
    return bool(_WINDOWS_CHANNEL.match(str(version).strip())) if version else False


# ------------------------------------------------------ python on windows
#
# Python's Windows installer lists eight components per install, under
# "Python Software Foundation", each versioned the MSI way: Python 3.14.3 is
# "3.14.3150.0" (micro * 1000 + release level). NVD files CPython as
# python/python. The MSI build number would appear newer than a
# 3.14.4 fix. The interpreter row carries the real version in its name, and
# is the install.
_PYTHON_MSI = re.compile(r"^Python (\d+\.\d+\.\d+) Core Interpreter\b", re.I)


def python_msi_version(vendor: str | None, product: str | None) -> str | None:
    """The interpreter row's real version (3.14.3) for a Windows Python
    install, else None."""
    if vendor_key(vendor) != vendor_key("Python Software Foundation"):
        return None
    match = _PYTHON_MSI.match(str(product or "").strip())
    return match.group(1) if match else None
