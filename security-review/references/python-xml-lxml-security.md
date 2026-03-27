# Python XML/lxml Security Reference Specification

## Overview

This specification defines rule-based security checks for Python code that parses XML using `lxml` and the Python standard library (`xml.etree.ElementTree`).
It is intended as a machine-readable reference for an AI security review tool that audits Python scripts, with a focus on XXE prevention, DoS mitigation, XPath injection, and namespace handling.

XML is not merely a data format — it includes features that become dangerous when processing **untrusted input** (anything not fully under your control): **External Entities/DTDs**, **Entity Expansion** (XML bombs), and **XPath evaluation** as its own query language.
Python's documentation explicitly warns that attackers can trigger **denial-of-service**, **local file access**, and **network connections** when processing attacker-controlled XML.[^1]

## Context and Threat Model

- **Target libraries:** `lxml.etree` and `xml.etree.ElementTree` (Python stdlib, based on Expat)
- **Untrusted input sources:** User-uploaded files, webhook payloads, scraped XML from third-party sources, CLI arguments, network responses, and any data originating outside the trust boundary of the application
- **Primary risks:** XXE (XML External Entity) injection leading to data exfiltration or SSRF; Billion Laughs / Entity Recursion DoS; XPath injection for authentication bypass or data access; namespace spoofing for logic bypasses; CDATA and comment injection
- **Out of scope:** Trusted internal XML pipelines where all sources are controlled; detailed register or semantics-level validation

## Security Defaults and Version Matrix

### How Python Handles XML by Default

Python's standard library (`xml.etree.ElementTree`) is based on **Expat**.
Python documents that **Expat does not access local files or make network connections by default**.
This is the core reason why classic XXE "URL/file fetching" does not trivially occur in stdlib parsers.[^1]

**lxml** behaves differently: the parser options are directly tied to libxml2 behavior, and historically lxml had entity handling that was significantly "feature-on" by default, making it a critical security concern when not explicitly hardened.[^2][^3]

### lxml XMLParser Security-Relevant Defaults (by version)

**Note:** In lxml 5.x the API documentation can be partially misleading (signature shows `resolve_entities=True`, but the documented/published default has changed). The authoritative reference is the documented default behavior and the changelog.[^4][^5]

| Library / Version | `resolve_entities` Default | `load_dtd` Default | `no_network` Default | Security Implication |
|---|---|---:|---:|---:---|
| lxml 3.x | `True`[^2][^6] | `False`[^2] | `True`[^2] | Entity expansion enabled by default — potentially exploitable XXE via locally defined entities |
| lxml 4.x | `True`[^7] | `False`[^7] | `True`[^7] | Same as 3.x |
| lxml 5.x | Default **`'internal'`** (no external file/URL entities)[^4][^5][^8] | `False`[^3][^9] | `True`[^3][^9] | External XXE disabled by default; can be re-enabled via `resolve_entities=True` |

**Important:** `no_network=True` prevents **network access**, but is not a "no external resources" guarantee.
lxml describes that for external entities (e.g., DTD), network access is typically blocked and loading is attempted locally or via catalogs.
This is effective against SSRF, but local file access is not automatically eliminated.[^10][^11][^12]

## Severity Calibration

Severity ratings depend on the deployment context:

- **CLI (local processing):** Medium — untrusted files may be processed, but blast radius is typically contained
- **Pipeline (batch processing):** High — larger blast radius, potential for resource exhaustion
- **Web API (internet-facing):** Critical — remote exploitation vector with data exfiltration/SSRF/DoS impact

## Rule Catalog

All rules are formulated so that a SAST or review tool can map them directly to checks (pattern -> finding -> fix).

---

### PY-XML-XXE-001 — lxml: Parse Untrusted XML Only with an Explicitly Hardened Parser

**Description:** Never use the default parser for attacker-controlled XML with lxml; set `resolve_entities=False`, `load_dtd=False`, `no_network=True`. (Even if using lxml 5+: explicit configuration is auditable and survives downgrades/forks.)[^2][^7][^8][^12]

**Vulnerable pattern:**

```python
from lxml import etree

# attacker-controlled bytes
xml = b"""<?xml version="1.0"?>
<!DOCTYPE r [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<r>&xxe;</r>"""

root = etree.fromstring(xml)  # Default parser (3.x/4.x: resolve_entities=True)
print(root.text)
```

**Fixed pattern (hardened, explicit):**

```python
from lxml import etree

SECURE_PARSER = etree.XMLParser(
    resolve_entities=False,
    load_dtd=False,
    no_network=True,
    huge_tree=False,
)

root = etree.fromstring(xml, parser=SECURE_PARSER)

# Optional: if your policy is "entities are completely forbidden":
if any(True for _ in root.iter(etree.Entity)):
    raise ValueError("XML entities are not allowed")
```

lxml recommends exactly this disabling of entity expansion (`resolve_entities=False`) for secure web service endpoints, and explicitly describes it as a countermeasure against DoS and file reads via entities.[^8][^12]

**Severity:** CLI: Medium | Pipeline: High | Web API: Critical

---

### PY-XML-XXE-002 — lxml: `resolve_entities=True`, `load_dtd=True`, or `no_network=False` on Untrusted Input Is Prohibited

**Description:** Once entity expansion and/or DTD loading is explicitly enabled, you are back in XXE territory. In lxml 5.x, external XXE is disabled by default, but can be explicitly re-enabled.[^5][^8][^4]

**Vulnerable pattern:**

```python
from lxml import etree

parser = etree.XMLParser(
    resolve_entities=True,  # re-enables external XXE
    load_dtd=True,          # DTD loading/parsing
    no_network=False,       # network allowed => SSRF risk
)

root = etree.fromstring(user_supplied_xml, parser=parser)
```

**Fixed pattern (policy: block all external loading):**

```python
from lxml import etree

parser = etree.XMLParser(
    resolve_entities=False,
    load_dtd=False,
    no_network=True,
    huge_tree=False,
)

root = etree.fromstring(user_supplied_xml, parser=parser)
```

If DTDs are genuinely needed (rare, but occurs): restrict them to **trusted documents only** and prefer **local XML Catalogs / custom Resolvers** while keeping network access blocked.
lxml describes Catalogs/Resolvers as mechanisms to control external loading while network access is typically blocked via `no_network`.[^10][^8][^12]

**Severity:** CLI: Medium-High | Pipeline: High | Web API: Critical

---

### PY-XML-XXE-003 — ElementTree: No Classic XXE URL/File Fetching by Default, but Treat DTD/Entities as an Attack Signal

**Description:** ElementTree (Expat) makes **no network connections** and **reads no local files** by default, but entities/DTDs can still cause DoS and logic problems and should be blocked on untrusted input.[^1][^13]

**Vulnerable pattern (DoS and robustness risk):**

```python
import xml.etree.ElementTree as ET

root = ET.fromstring(user_supplied_xml)  # no pre-check, no limits
```

**Fixed pattern (stdlib-only, strict "no DTD/Entity" policy):**

```python
import xml.etree.ElementTree as ET

def parse_untrusted_etree(xml_bytes: bytes) -> ET.Element:
    # XML keywords are case-sensitive; DOCTYPE/ENTITY are reliably detectable
    if b"<!DOCTYPE" in xml_bytes or b"<!ENTITY" in xml_bytes:
        raise ValueError("DTD/Entity not allowed")
    return ET.fromstring(xml_bytes)

root = parse_untrusted_etree(user_supplied_xml_bytes)
```

Rationale: Python explicitly names entity expansion as a DoS risk (Billion Laughs / quadratic blowup) and ties the hazard to the parser/Expat version.[^1]

**Severity:** CLI: Low-Medium | Pipeline: Medium | Web API: Medium-High (primarily DoS/robustness, not classic XXE fetching)

---

### PY-XML-DOS-001 — Prevent Entity Expansion (Billion Laughs / Quadratic Blowup) Actively

**Description:** Block entity expansion in lxml (`resolve_entities=False`) and block DTD/entities in ElementTree (or use safe wrappers), otherwise XML bombs are possible.[^1][^14][^8]

**Vulnerable pattern:**

```python
from lxml import etree

# (heavily truncated) typical entity expansion bomb
xml_bomb = b"""<!DOCTYPE lolz [
 <!ENTITY a "lol">
 <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
 <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
]>
<lolz>&c;</lolz>"""

root = etree.fromstring(xml_bomb)  # dependent on version/settings, risky
```

**Fixed pattern (lxml, policy: no entities):**

```python
from lxml import etree

parser = etree.XMLParser(
    resolve_entities=False,
    load_dtd=False,
    no_network=True,
    huge_tree=False,
)

root = etree.fromstring(xml_bomb, parser=parser)

if any(True for _ in root.iter(etree.Entity)):
    raise ValueError("Entities are not allowed")
```

lxml itself recommends `resolve_entities=False` followed by optional scanning for `etree.Entity` to comprehensively prohibit entities.[^8][^15]

**Severity:** CLI: Medium | Pipeline: High | Web API: High (DoS is a classic remote-impact issue)

---

### PY-XML-DOS-002 — Enforce Size and Resource Limits; Do Not Simply Parse to Full DOM

**Description:** Set hard limits on input bytes and prefer streaming (`iterparse`) over building the complete tree for untrusted or large inputs.[^8][^1]

**Vulnerable pattern:**

```python
from lxml import etree

# Web API: request body is attacker-controlled
root = etree.fromstring(request_body_bytes)  # uncapped
```

**Fixed pattern (hard input limits + streaming pattern):**

```python
from lxml import etree
from io import BytesIO

MAX_XML_BYTES = 5 * 1024 * 1024  # example: 5 MiB

def parse_streaming(xml_bytes: bytes):
    if len(xml_bytes) > MAX_XML_BYTES:
        raise ValueError("XML too large")

    parser = etree.XMLParser(
        resolve_entities=False,
        load_dtd=False,
        no_network=True,
        huge_tree=False,
    )

    # iterparse: processes incrementally, allows custom semantic limits
    for event, elem in etree.iterparse(BytesIO(xml_bytes), events=("end",), parser=parser):
        # ... semantic checks ...
        elem.clear()
```

Python names "decompression bombs" and entity expansion explicitly as DoS vectors; lxml recommends incremental parsing over "everything in one shot" for secure endpoints.[^1][^8]

**Severity:** CLI: Low-Medium | Pipeline: Medium | Web API: High

---

### PY-XML-HUGE-001 — lxml `huge_tree=True` Only for Trusted Data; Otherwise Disable the DoS Fuse

**Description:** `huge_tree=True` disables libxml2 "safety boundaries" and dramatically raises various limits (text/CDATA/Entity values up to ~1 GB; depth, etc.). This is the opposite of what you want with untrusted input.[^16][^17][^8]

**Vulnerable pattern:**

```python
from lxml import etree

parser = etree.XMLParser(huge_tree=True)  # relaxes DoS limits
root = etree.fromstring(user_supplied_xml, parser=parser)
```

**Fixed pattern:**

```python
from lxml import etree

parser = etree.XMLParser(
    huge_tree=False,        # default: limits remain active
    resolve_entities=False,
    load_dtd=False,
    no_network=True,
)
root = etree.fromstring(user_supplied_xml, parser=parser)
```

libxml2 documents that `XML_PARSE_HUGE` (the mechanism behind `huge_tree`) drastically raises internal limits for text/tags/comments/PI/CDATA/Entity values, name lengths, and nesting depths.[^17]
lxml also emphasizes: libxml2 has had hard limits against XML bombs since version 2.7, and `huge_tree` can disable these limits for trusted large XML — the defaults keep them active.[^8][^17]

**Severity:** CLI: Medium | Pipeline: High | Web API: High-Critical (DoS easily triggered remotely)

---

### PY-XML-XPATH-001 — lxml: Never Build XPath via String Concatenation with Untrusted Input; Use XPath Variables

**Description:** XPath injection arises when user-controlled input is spliced into XPath strings. lxml supports XPath variables and recommends exactly this as the fix.[^18][^8][^19]

**Vulnerable pattern:**

```python
# username is user-controlled
expr = f"//user[@name='{username}']"
node = root.xpath(expr)[0]
```

**Fixed pattern (XPath variables):**

```python
expr = "//user[@name=$username]"
nodes = root.xpath(expr, username=username)
node = nodes[0] if nodes else None
```

lxml explicitly demonstrates XPath variable usage (`root.xpath(expr, name="...")`) and warns that XPath is similar to SQL regarding injection and should not be constructed via string formatting.[^19][^8]

**Severity:** CLI: Low-Medium | Pipeline: Medium | Web API: High (auth/data bypass possible depending on use case)

---

### PY-XML-XPATH-002 — ElementTree: Do Not Dynamically Compose "XPath subset" from User Strings; Filter Programmatically Instead

**Description:** ElementTree supports only an XPath subset; dynamic paths from untrusted input are still an injection/DoS/logic-bypass risk.[^20][^18]

**Vulnerable pattern:**

```python
import xml.etree.ElementTree as ET

# user_input is spliced into XPath-like expression
node = root.findall(f".//user[@name='{user_input}']")
```

**Fixed pattern (filter in Python, no XPath string manipulation):**

```python
target = None
for el in root.iter("user"):   # tag from constant/allowlisted string
    if el.get("name") == user_input:
        target = el
        break
```

ElementTree documents XPath support as intentionally limited; that is precisely why "simply assembling strings" is neither robust nor secure by construction.[^20][^18]

**Severity:** CLI: Low | Pipeline: Low-Medium | Web API: Medium

---

### PY-XML-NS-001 — Prevent Namespace Spoofing: Always Check Expanded Names (Namespace-URI + Local-Name)

**Description:** XML names with namespaces are **not** "prefix + name"; they are an **expanded name** consisting of (Namespace-URI, Local-Name). Prefixes are syntactic sugar only and must not be used as a security feature.[^21][^20]

**Vulnerable pattern (local-name/prefix-based check):**

```python
# Attacker can change namespace URI, local-name stays the same
if elem.tag.endswith("}Invoice"):   # only local-name / string hack
    process_invoice(elem)

# or XPath: local-name() ignores namespace completely
root.xpath("//*[local-name()='Invoice']")
```

**Fixed pattern (exact `{uri}local` match):**

```python
EXPECTED_NS = "http://example.com/invoice"
if elem.tag == f"{{{EXPECTED_NS}}}Invoice":
    process_invoice(elem)
```

W3C defines expanded names as a pair (Namespace Name/URI, Local Name).
ElementTree documents that `prefix:sometag` expands to `{uri}sometag` during parsing and that default namespaces are applied to all unprefixed tags.[^21][^20]

**Severity:** CLI: Medium | Pipeline: Medium-High | Web API: High (classic logic bypass, e.g., "I cannot find the element => allow")

---

### PY-XML-NS-002 — Use Clark Notation Correctly; Treat Default-Namespace Pitfalls as Security Bugs

**Description:** If you ignore namespaces, `find()`/`findall()` returns "nothing" even though the element exists. If your logic interprets "not found" as "ok, accept it," you have a logic bypass.
ElementTree explicitly shows that default namespaces attach URIs to all unprefixed tags and that you must use either Clark notation or namespace mapping.[^20][^21]

**Vulnerable pattern (implicit "element not found => accept"):**

```python
# Document has default namespace => tag is internally "{uri}Signature"
if root.find("Signature") is None:
    allow_request()  # can be false positive
```

**Fixed pattern (namespace mapping or Clark notation):**

```python
ns = {"ds": "http://www.w3.org/2000/09/xmldsig#"}
sig = root.find("ds:Signature", ns)
if sig is None:
    deny_request()
```

ElementTree documents exactly this pattern (namespace dict + prefixes as your own query notation).[^20][^21]

**Severity:** CLI: Medium | Pipeline: Medium | Web API: High (policy checks are accidentally skipped)

---

### PY-XML-CDATA-001 — CDATA Is Not a Sanitizer: Block or Correctly Handle the `]]>` Edge Case

**Description:** CDATA **cannot** be nested and **must not** contain `]]>`. If you "simply wrap" untrusted input in CDATA and concatenate strings, you risk markup injection or at minimum parse errors/DoS.[^22][^23]

**Vulnerable pattern:**

```python
# user_text may contain "]]><evil/>"
xml = f"<root><![CDATA[{user_text}]]></root>"
```

**Fixed pattern (recommended: builder, normal text escaping):**

```python
from lxml import etree

root = etree.Element("root")
root.text = user_text          # Serializer escapes <, &, etc.
safe_xml = etree.tostring(root, encoding="utf-8")
```

XML 1.0 specifies: inside CDATA only the end delimiter `]]>` is recognized as markup; CDATA must not contain `]]>` and cannot nest.[^22]

**Severity:** CLI: Low-Medium | Pipeline: Medium | Web API: Medium-High (injection/DoS depending on downstream processing)

---

### PY-XML-COMMENT-001 — Do Not Place Untrusted Data in XML Comments

**Description:** XML comments must not contain the character sequence `--` and must not end with `--->`. String concatenation with untrusted input can lead to comment breakout/markup injection or parse failures.[^22]

**Vulnerable pattern:**

```python
xml = f"<!-- {user_text} -->"  # user_text can be '--><evil/><!--'
```

**Fixed pattern (no comments for untrusted text; use text nodes):**

```python
from xml.etree.ElementTree import Element, tostring

root = Element("root")
root.text = user_text
xml = tostring(root, encoding="utf-8")
```

W3C XML 1.0 explicitly forbids `--` inside comments; additionally the grammar shows that `--->` is not a valid comment end.[^22]

**Severity:** CLI: Low | Pipeline: Medium | Web API: Medium-High (depending on whether output is later parsed/executed)

---

### PY-XML-FACTORY-001 — Secure Parser Factory: One Hardened Parsing API Per Codebase; No "Wild West" Calls

**Description:** Centralize parsing in exactly one place (factory/helper). This reduces review surface, makes SAST trivial, and prevents `fromstring()` without a parser from reappearing anywhere in the code.
lxml explicitly recommends: keep network off, no external DTDs, entity expansion off; also: XPath not via string formatting.[^8][^12]

**Vulnerable pattern (ad-hoc, hard to audit):**

```python
# scattered throughout the codebase
doc = etree.fromstring(xml_bytes)
node = doc.xpath(f"//user[@id='{user_id}']")
```

**Fixed pattern (single entry point, lxml + stdlib):**

```python
from lxml import etree
import xml.etree.ElementTree as ET

_LXML_SECURE = etree.XMLParser(
    resolve_entities=False,
    load_dtd=False,
    no_network=True,
    huge_tree=False,
)

MAX_XML_BYTES = 5 * 1024 * 1024

def parse_untrusted_lxml(xml_bytes: bytes) -> etree._Element:
    if len(xml_bytes) > MAX_XML_BYTES:
        raise ValueError("XML too large")
    root = etree.fromstring(xml_bytes, parser=_LXML_SECURE)
    if any(True for _ in root.iter(etree.Entity)):
        raise ValueError("Entities not allowed")
    return root

def parse_untrusted_etree(xml_bytes: bytes) -> ET.Element:
    if len(xml_bytes) > MAX_XML_BYTES:
        raise ValueError("XML too large")
    if b"<!DOCTYPE" in xml_bytes or b"<!ENTITY" in xml_bytes:
        raise ValueError("DTD/Entity not allowed")
    return ET.fromstring(xml_bytes)
```

**Severity:** CLI: Medium | Pipeline: High | Web API: High (because "one forgotten spot" is often the entire bug)

---

## Secure Parser Factory

If you operationalize **one thing** from this document: create a parser factory and a parsing wrapper that is the **only permitted API** for parsing untrusted XML in the project.

### Recommended Default Policy for Untrusted XML

**lxml (robust across 3.x/4.x/5.x):**
- `resolve_entities=False` (entities preserved as `etree.Entity` -> you can hard-block them)[^8][^12]
- `load_dtd=False` and no DTD-based validation on untrusted input[^9][^8]
- `no_network=True` (SSRF fuse)[^9][^10]
- `huge_tree=False` (keep libxml2 limits active)[^17][^8]

**ElementTree (stdlib):**
- Pre-filter: reject `<!DOCTYPE` / `<!ENTITY` (strict policy)
- Limit input size (bytes)
- No dynamic XPath strings; if selection is needed, filter in Python[^20][^1]

This policy is intentionally "boring" — boring is good. If you genuinely need entities/DTDs: that is a **separate trust mode** (e.g., only local, signed inputs), not the default.

## ElementTree vs lxml: Security Trade-offs

**ElementTree (stdlib) is "fewer features => smaller attack surface"** regarding classic XXE fetching, because Expat does not access files or networks by default.[^1]
At the same time, entity expansion remains a DoS concern (dependent on Expat versions and parser limits), and ElementTree's XPath subset leads many developers to work with string hacks.[^1][^20]

**lxml is "more power => more responsibility"**: full XPath functionality (including variables), DTD/Entity handling, XInclude, etc. This is highly productive but requires explicit secure configuration. lxml itself describes: for secure web service endpoints, keep network off, no external DTDs, entity expansion off; XPath not via string formatting.[^8][^24]

**Pragmatic recommendation (security-driven, not religious):**
- If you only need simple parsing/traversal: **ElementTree + strict DTD/Entity policy + limits**.[^1][^20]
- If you need XPath/XSLT/Schema validation: **lxml**, but only through the hardened factory parser (`resolve_entities=False`, `load_dtd=False`, `no_network=True`, `huge_tree=False`) and with XPath variables.[^8][^19][^17]

## Summary Table

| Rule ID | One-liner | CLI | Pipeline | Web API | Core Fix |
|---|---|---:|---:|---:|---|
| PY-XML-XXE-001 | lxml: Parse untrusted XML only with hardened parser | Medium | High | Critical | `resolve_entities=False`, `load_dtd=False`, `no_network=True`[^8][^12] |
| PY-XML-XXE-002 | lxml: `resolve_entities=True`/`load_dtd=True`/`no_network=False` on untrusted input prohibited | Medium-High | High | Critical | Do not re-enable features; if needed, only for trusted + allowlist/resolver[^5][^10] |
| PY-XML-XXE-003 | ElementTree: no classic XXE fetching by default, but block DTD/entities | Low-Medium | Medium | Medium-High | Reject `<!DOCTYPE`/`<!ENTITY` + limits[^1][^13] |
| PY-XML-DOS-001 | Prevent entity expansion (Billion Laughs) | Medium | High | High | Disable/ban entities; optionally reject `etree.Entity`[^1][^8] |
| PY-XML-DOS-002 | Resource limits + streaming instead of "full DOM" | Low-Medium | Medium | High | Byte limit + `iterparse()` + semantic limits[^8][^1] |
| PY-XML-HUGE-001 | `huge_tree=True` only for trusted data | Medium | High | High-Critical | `huge_tree=False`; keep limits active[^17][^8] |
| PY-XML-XPATH-001 | lxml: Never build XPath from strings; use variables | Low-Medium | Medium | High | `root.xpath("//x[@a=$v]", v=val)`[^8][^19] |
| PY-XML-XPATH-002 | ElementTree: no dynamic XPath strings; filter in Python | Low | Low-Medium | Medium | Iteration + attribute comparison[^20][^18] |
| PY-XML-NS-001 | Prevent namespace spoofing: check expanded name | Medium | Medium-High | High | Exact `{uri}local` match[^21][^20] |
| PY-XML-NS-002 | Treat default-namespace pitfalls as security bugs | Medium | Medium | High | Namespace mapping / Clark notation[^20][^21] |
| PY-XML-CDATA-001 | CDATA is not a sanitizer; handle `]]>` edge case | Low-Medium | Medium | Medium-High | Builder/text nodes instead of string concatenation[^22] |
| PY-XML-COMMENT-001 | No untrusted data in comments | Low | Medium | Medium-High | No comment concatenation; use text nodes[^22] |
| **Recommended next step** | **Implement these rules as SAST heuristics + add 3 regression tests (XXE file/entity, Billion Laughs, XPath injection) against your central parser factory to prevent accidental re-use of defaults.** | | | | |

***

## Sources

- Python xml.etree.ElementTree documentation – Expat-based parsing, entity expansion as DoS risk, default safe behavior.[^1]
- lxml API documentation and source – Parser options, security-relevant defaults, XMLParser configuration.[^2][^3][^7][^8]
- lxml 5.x changelog and release notes – Default behavior changes for `resolve_entities` in lxml 5.x.[^4][^5]
- lxml security documentation – Secure web service endpoint recommendations, network off, no external DTDs, entity expansion off.[^8]
- lxml parser security analysis – Community analysis of lxml XXE and entity handling across versions.[^6][^12]
- lxml no_network behavior – How `no_network` works and its relationship to catalog/resolver loading.[^10][^11][^12]
- libxml2 XML_PARSE_HUGE documentation – What `huge_tree` relaxes and why it is dangerous for untrusted input.[^16][^17]
- XPath injection and mitigation – lxml XPath variable usage and injection risks.[^18][^19]
- ElementTree namespace handling – W3C expanded names, Clark notation, namespace mapping.[^20][^21]
- W3C XML 1.0 specification – CDATA and comment syntax rules.[^22][^23]
- lxml XXE exploitation analysis – Detailed analysis of lxml XXE vectors and countermeasures.[^12][^15]
- lxml vs ElementTree feature comparison – Practical guidance on when to use which library.[^24]

## Rule Checklist — Did you check all of these?

Before finalizing the report, verify each rule was considered:

| Rule-ID | Topic | Checked? |
|---|---|---|
| PY-XML-XXE-001 | lxml: hardened parser for untrusted XML | ☐ |
| PY-XML-XXE-002 | lxml: disable entity resolution and DTD loading | ☐ |
| PY-XML-XXE-003 | ElementTree: block DTDs and entities | ☐ |
| PY-XML-DOS-001 | Prevent entity expansion (Billion Laughs) | ☐ |
| PY-XML-DOS-002 | Enforce size and resource limits | ☐ |
| PY-XML-HUGE-001 | lxml huge_tree only for trusted data | ☐ |
| PY-XML-XPATH-001 | lxml: no dynamic XPath from strings | ☐ |
| PY-XML-XPATH-002 | ElementTree: no dynamic XPath | ☐ |
| PY-XML-NS-001 | Prevent namespace spoofing | ☐ |
| PY-XML-NS-002 | Use Clark notation for namespaces | ☐ |
| PY-XML-CDATA-001 | CDATA is not a sanitizer | ☐ |
| PY-XML-COMMENT-001 | No untrusted data in XML comments | ☐ |
| PY-XML-FACTORY-001 | Secure parser factory for consistent parsing | ☐ |

---
> *Part of the security-review skill — GitHub: MA1503*
