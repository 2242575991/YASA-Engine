"""Static-analysis fixtures only; these functions are never executed.

bad_* expects one finding; good_* expects none. UAST snapshot: v0.2.22.
"""
import ldap
import ldap3
import ldap.filter as filters
from ldap.dn import escape_dn_chars as escape_dn
from ldap3.utils.conv import escape_filter_chars as escape3
from ldap3.utils.dn import escape_rdn
from lxml import etree
import xml.etree.ElementTree as ET
from flask import redirect as flask_redirect
from django.shortcuts import redirect as django_redirect
from django.http import HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme as allowed_url
from fastapi.responses import RedirectResponse as FastRedirect
from starlette.responses import RedirectResponse as StarRedirect
from urllib.parse import urlparse
import sys
import os

HOSTS = {"trusted.example", "other.example"}
ROUTES = {"home": "/home", "help": "/help"}


def bad_ldap_filter(request):
    conn = ldap.initialize("ldap://localhost")
    conn.search_s("dc=example", 2, "(uid=" + request.args.get("u") + ")")


def bad_ldap_search(value):
    ldap.search("dc=example", 2, f"(uid={value})")


def bad_ldap_extended(value):
    ldap.search_ext_s("dc=example", 2, filterstr="(uid=%s)" % value)


def bad_ldap_dn(value):
    ldap.search_s("uid=" + value + ",dc=example", 2, "(uid=guest)")


def bad_ldap3_filter(value):
    conn = ldap3.Connection("localhost")
    conn.search(search_base="dc=example", search_filter="(uid={})".format(value))


def bad_ldap3_dn(value):
    ldap3.Connection("localhost").search("uid=" + value, "(uid=guest)")


def good_ldap_filter(value):
    ldap.search_s("dc=example", 2, "(uid=" + filters.escape_filter_chars(value) + ")")


def good_ldap_dn(value):
    ldap.search_s("uid=" + escape_dn(value), 2, "(uid=guest)")


def good_ldap3_filter(value):
    ldap3.Connection("localhost").search("dc=example", "(uid=" + escape3(value) + ")")


def good_ldap3_dn(value):
    ldap3.Connection("localhost").search("uid=" + escape_rdn(value), "(uid=guest)")


def bad_wrong_escape(value):
    ldap.search_s("dc=example", 2, "(uid=" + escape_dn(value) + ")")


def bad_escape_reassigned(value):
    cleaned = filters.escape_filter_chars(value)
    cleaned = value
    ldap.search_s("dc=example", 2, cleaned)


def good_ldap_allowlist(value):
    if value in ("alice", "bob"):
        ldap.search_s("dc=example", 2, "(uid=" + value + ")")


def bad_xpath_interpolated(value, elem):
    elem.xpath(f"//user[@name='{value}']")


def bad_xpath_constructor(value):
    etree.XPath("//user[@name='" + value + "']")


def bad_elementtree_find(value, elem):
    elem.find(".//user/" + value)


def bad_elementtree_findall(value):
    ET.fromstring("<users/>").findall(".//" + value)


def good_xpath_bindings(value, elem):
    elem.xpath("//user[@name=$u]", u=value)


def good_xpath_allowlist(value, elem):
    if value not in {"alice", "bob"}:
        return
    elem.xpath("//user[@name='" + value + "']")


def bad_xpath_binding_and_query(value, elem):
    elem.xpath(value, u=value)


def bad_flask(value):
    return flask_redirect(value)


def bad_django(value):
    return django_redirect(to=value)


def bad_django_http(value):
    return HttpResponseRedirect(redirect_to=value)


def bad_fastapi(value):
    return FastRedirect(url=value)


def bad_starlette(value):
    return StarRedirect(value)


def good_django_hosts(value):
    if allowed_url(value, allowed_hosts=HOSTS, require_https=True):
        return django_redirect(value)


def good_django_early_return(value):
    if not allowed_url(value, allowed_hosts={"trusted.example"}, require_https=True):
        return
    return HttpResponseRedirect(value)


def good_relative(value):
    parsed = urlparse(value)
    if not parsed.scheme and not parsed.netloc and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return flask_redirect(value)


def good_host_and_scheme(value):
    parsed = urlparse(value)
    if parsed.hostname in HOSTS and parsed.scheme in ("http", "https"):
        return FastRedirect(value)


def good_nested_host_and_scheme(value):
    parsed = urlparse(value)
    if parsed.hostname in HOSTS:
        if parsed.scheme in ("http", "https"):
            return StarRedirect(value)


def good_route_map(key):
    return flask_redirect(ROUTES[key])


def good_route_get(key):
    return flask_redirect(ROUTES.get(key, "/home"))


def good_redirect_allowlist(value):
    if value in ("/home", "/help"):
        return flask_redirect(value)


def good_constant():
    return flask_redirect("/home")


def bad_slash_only(value):
    if value.startswith("/"):
        return flask_redirect(value)


def bad_https_prefix(value):
    if value.startswith("https://trusted.example"):
        return flask_redirect(value)


def bad_substring(value):
    if "trusted.example" in value:
        return flask_redirect(value)


def bad_string_allowlist(value):
    if value in "https://trusted.example":
        return flask_redirect(value)


def bad_hostname_only(value):
    parsed = urlparse(value)
    if parsed.hostname in HOSTS:
        return flask_redirect(value)


def bad_relative_backslash(value):
    parsed = urlparse(value)
    if not parsed.scheme and not parsed.netloc and value.startswith("/") and not value.startswith("//"):
        return flask_redirect(value)


def bad_relative_double_slash(value):
    parsed = urlparse(value)
    if not parsed.scheme and not parsed.netloc and value.startswith("/") and "\\" not in value:
        return flask_redirect(value)


def bad_guard_reassigned(value, replacement):
    if allowed_url(value, allowed_hosts=HOSTS, require_https=True):
        value = replacement
        return flask_redirect(value)


def bad_parsed_reassigned(value, replacement):
    parsed = urlparse(value)
    value = replacement
    if parsed.hostname in HOSTS and parsed.scheme in ("http", "https"):
        return flask_redirect(value)


def bad_guard_sibling(value):
    if allowed_url(value, allowed_hosts=HOSTS, require_https=True):
        pass
    return flask_redirect(value)


def bad_guard_other_value(value, other):
    if allowed_url(other, allowed_hosts=HOSTS, require_https=True):
        return flask_redirect(value)


def bad_dynamic_hosts(value, hosts):
    if allowed_url(value, allowed_hosts=hosts, require_https=True):
        return flask_redirect(value)


def bad_no_https_requirement(value):
    if allowed_url(value, allowed_hosts=HOSTS):
        return flask_redirect(value)


def bad_guard_or(value, flag):
    if allowed_url(value, allowed_hosts=HOSTS, require_https=True) or flag:
        return flask_redirect(value)


def bad_route_mutated(key, replacement):
    routes = {"home": "/home"}
    routes[key] = replacement
    return flask_redirect(routes[key])


def bad_hosts_mutated(value, replacement):
    hosts = {"trusted.example"}
    hosts.add(replacement)
    if allowed_url(value, allowed_hosts=hosts, require_https=True):
        return flask_redirect(value)


def bad_shadowed_guard(value, allowed_url):
    if allowed_url(value, allowed_hosts=HOSTS, require_https=True):
        return flask_redirect(value)


def bad_shadowed_escape(value, escape_dn):
    ldap.search_s(escape_dn(value), 2, "(uid=guest)")


def bad_script_input():
    return flask_redirect(input())


def bad_xpath_escaped_for_ldap(value, elem):
    elem.xpath(filters.escape_filter_chars(value))


def bad_redirect_escaped_for_ldap(value):
    return flask_redirect(filters.escape_filter_chars(value))


def bad_guard_transformed_value(value):
    checked = value.strip()
    if allowed_url(checked, allowed_hosts=HOSTS, require_https=True):
        return flask_redirect(value)


def bad_opaque_hosts_mutation(value, mutate):
    hosts = {"trusted.example"}
    mutate(hosts)
    if allowed_url(value, allowed_hosts=hosts, require_https=True):
        return flask_redirect(value)


def bad_loop_backedge(values):
    target = "/home"
    for value in values:
        flask_redirect(target)
        target = value


def bad_closure(value):
    def forward():
        return flask_redirect(value)
    forward()


def bad_cli_argv():
    return flask_redirect(sys.argv[1])


def bad_environment():
    return flask_redirect(os.environ["NEXT"])


def bad_getenv():
    return flask_redirect(os.getenv("NEXT"))


def bad_filter_escape_for_dn(value):
    ldap.search_s(filters.escape_filter_chars(value), 2, "(uid=guest)")


def bad_dynamic_xpath_keyword(value, elem):
    elem.xpath(_path=value, u="alice")


def bad_dynamic_route_default(value, key):
    return flask_redirect(ROUTES.get(key, value))


def bad_wildcard_host(value):
    if allowed_url(value, allowed_hosts={"*"}, require_https=True):
        return flask_redirect(value)


def bad_non_http_scheme(value):
    parsed = urlparse(value)
    if parsed.hostname in HOSTS and parsed.scheme in ("https", "ftp"):
        return flask_redirect(value)


def good_alias_guard(value):
    alias = value
    if allowed_url(alias, allowed_hosts=HOSTS, require_https=True):
        return flask_redirect(value)


def good_negative_host_guard(value):
    parsed = urlparse(value)
    if parsed.hostname not in HOSTS or parsed.scheme not in ("http", "https"):
        return
    return flask_redirect(value)


def good_guarded_conditional(value):
    return flask_redirect(value if allowed_url(value, allowed_hosts=HOSTS, require_https=True) else "/home")
