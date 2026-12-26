import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'
import {
  assessJavaRedirect,
  JAVA_OPEN_REDIRECT_SINKS,
  type JavaRedirectNode,
} from '../../src/checker/taint/java/java-open-redirect-guards'

const JavaParser = require('../../src/engine/parser/java/java-ast-builder')
const AstUtil = require('../../src/util/ast-util')

const checkerId = 'taint_flow_java_open_redirect_guard'
const root = path.resolve(__dirname, '../..')
const imports = `
import java.net.URI;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.servlet.view.RedirectView;
import org.springframework.web.servlet.ModelAndView;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import javax.ws.rs.core.Response;
import org.springframework.web.bind.annotation.GetMapping;
`
const fields = `
private static final Set<String> ALLOWED_HOSTS = Set.of("app.example.com", "login.example.com");
private static final Set<String> ALLOWED_TARGETS = Set.of("/home", "/account");
private static final Map<String, String> ROUTES = Map.of("home", "/home", "account", "/account");
`
const parameters =
  'HttpServletRequest request, HttpServletResponse response, jakarta.servlet.http.HttpServletRequest jakartaRequest, jakarta.servlet.http.HttpServletResponse jakartaResponse, RedirectView view, HttpHeaders headers, ResponseEntity.BodyBuilder builder, Response.ResponseBuilder jaxBuilder, String url, String id, boolean flag, String other'
const relative = 'url.startsWith("/") && !url.startsWith("//") && !url.contains("\\\\")'
const rejectRelative = '!url.startsWith("/") || url.startsWith("//") || url.contains("\\\\")'
const scheme = '("http".equals(uri.getScheme()) || "https".equals(uri.getScheme()))'

type Case = {
  title: string
  code: string
  safe?: boolean
  method?: string
  extraFields?: string
  real?: boolean
}

// These cases deliberately share the Java parser used by production analysis.
const cases: Case[] = [
  {
    title: 'servlet parameter source',
    code: 'String target = request.getParameter("next"); response.sendRedirect(target);',
    safe: false,
    real: true,
  },
  {
    title: 'servlet header source',
    code: 'String target = request.getHeader("Next"); response.sendRedirect(target);',
    safe: false,
    real: true,
  },
  {
    title: 'servlet query source',
    code: 'String target = request.getQueryString(); response.sendRedirect(target);',
    safe: false,
    real: true,
  },
  {
    title: 'servlet URI source',
    code: 'String target = request.getRequestURI(); response.sendRedirect(target);',
    safe: false,
    real: true,
  },
  { title: 'servlet sendRedirect', code: 'response.sendRedirect(url);', safe: false, real: true },
  {
    title: 'servlet Location header',
    code: 'response.setHeader("Location", url);',
    safe: false,
    method: 'setHeader',
    real: true,
  },
  {
    title: 'case insensitive Location',
    code: 'response.addHeader("lOcAtIoN", url);',
    safe: false,
    method: 'addHeader',
    real: true,
  },
  {
    title: 'constant header alias',
    code: 'String header = "LOCATION"; response.setHeader(header, url);',
    safe: false,
    method: 'setHeader',
    real: true,
  },
  { title: 'other response header', code: 'response.setHeader("X-Target", url);', method: 'setHeader', real: true },
  { title: 'dynamic response header', code: 'response.addHeader(other, url);', method: 'addHeader' },
  {
    title: 'RedirectView constructor',
    code: 'new RedirectView(url);',
    safe: false,
    method: 'RedirectView',
    real: true,
  },
  { title: 'RedirectView setter', code: 'view.setUrl(url);', safe: false, method: 'setUrl', real: true },
  {
    title: 'ModelAndView redirect',
    code: 'new ModelAndView("redirect:" + url);',
    safe: false,
    method: 'ModelAndView',
    real: true,
  },
  { title: 'ModelAndView plain view', code: 'new ModelAndView("pages/" + url);', method: 'ModelAndView', real: true },
  {
    title: 'ModelAndView redirect alias',
    code: 'String route = "redirect:" + url; new ModelAndView(route);',
    safe: false,
    method: 'ModelAndView',
    real: true,
  },
  {
    title: 'Spring builder location',
    code: 'builder.location(URI.create(url));',
    safe: false,
    method: 'location',
    real: true,
  },
  {
    title: 'Spring builder chain',
    code: 'ResponseEntity.status(302).location(URI.create(url));',
    safe: false,
    method: 'location',
    real: true,
  },
  {
    title: 'HttpHeaders location',
    code: 'headers.setLocation(URI.create(url));',
    safe: false,
    method: 'setLocation',
    real: true,
  },
  {
    title: 'JAX-RS seeOther',
    code: 'Response.seeOther(URI.create(url));',
    safe: false,
    method: 'seeOther',
    real: true,
  },
  {
    title: 'JAX-RS temporaryRedirect',
    code: 'Response.temporaryRedirect(URI.create(url));',
    safe: false,
    method: 'temporaryRedirect',
    real: true,
  },
  {
    title: 'JAX-RS chained location',
    code: 'Response.status(302).location(URI.create(url));',
    safe: false,
    method: 'location',
    real: true,
  },
  {
    title: 'JAX-RS builder location',
    code: 'jaxBuilder.location(URI.create(url));',
    safe: false,
    method: 'location',
    real: true,
  },
  {
    title: 'Jakarta servlet response',
    code: 'jakartaResponse.sendRedirect(url);',
    safe: false,
    real: true,
  },
  {
    title: 'Jakarta JAX-RS response',
    code: 'jakarta.ws.rs.core.Response.seeOther(URI.create(url));',
    safe: false,
    method: 'seeOther',
    real: true,
  },
  { title: 'unrelated receiver', code: 'other.sendRedirect(url);' },
  { title: 'unrelated location method', code: 'other.location(URI.create(url));', method: 'location' },
  {
    title: 'strict relative positive branch',
    code: `if (${relative}) { response.sendRedirect(url); }`,
    safe: true,
    real: true,
  },
  {
    title: 'strict relative terminating reject',
    code: `if (${rejectRelative}) { return; } response.sendRedirect(url);`,
    safe: true,
    real: true,
  },
  {
    title: 'strict relative throw reject',
    code: `if (${rejectRelative}) { throw new IllegalArgumentException(); } response.sendRedirect(url);`,
    safe: true,
  },
  {
    title: 'strict relative separate rejects',
    code: 'if (!url.startsWith("/")) return; if (url.startsWith("//")) return; if (url.contains("\\\\")) return; response.sendRedirect(url);',
    safe: true,
    real: true,
  },
  {
    title: 'strict relative else branch',
    code: `if (${rejectRelative}) { log(url); } else { response.sendRedirect(url); }`,
    safe: true,
  },
  {
    title: 'single slash check insufficient',
    code: 'if (url.startsWith("/")) response.sendRedirect(url);',
    safe: false,
    real: true,
  },
  {
    title: 'missing backslash rejection',
    code: 'if (url.startsWith("/") && !url.startsWith("//")) response.sendRedirect(url);',
    safe: false,
    real: true,
  },
  {
    title: 'missing double slash rejection',
    code: 'if (url.startsWith("/") && !url.contains("\\\\")) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'missing leading slash restriction',
    code: 'if (!url.startsWith("//") && !url.contains("\\\\")) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'nonterminating relative reject',
    code: `if (${rejectRelative}) { log(url); } response.sendRedirect(url);`,
    safe: false,
    real: true,
  },
  {
    title: 'sendError alone does not terminate',
    code: `if (${rejectRelative}) { response.sendError(400); } response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'relative guard occurs late',
    code: `response.sendRedirect(url); if (${rejectRelative}) return;`,
    safe: false,
    real: true,
  },
  {
    title: 'guard checks a different value',
    code: `if (other.startsWith("/") && !other.startsWith("//") && !other.contains("\\\\")) response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'relative guard invalidated by assignment',
    code: `if (${rejectRelative}) return; url = other; response.sendRedirect(url);`,
    safe: false,
    real: true,
  },
  {
    title: 'relative guard invalidated in branch',
    code: `if (${rejectRelative}) return; if (flag) url = other; response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'alias of a guarded string',
    code: `if (${rejectRelative}) return; String target = url; response.sendRedirect(target);`,
    safe: true,
  },
  {
    title: 'alias taken before reassignment',
    code: `String target = url; if (${rejectRelative}) return; url = other; response.sendRedirect(target);`,
    safe: true,
  },
  {
    title: 'unguarded alias retains original value',
    code: `String target = url; url = "/home"; response.sendRedirect(target);`,
    safe: false,
  },
  {
    title: 'OR cannot substitute for conjunction',
    code: 'if (url.startsWith("/") || !url.startsWith("//") || !url.contains("\\\\")) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'offset startsWith is insufficient',
    code: 'if (url.startsWith("/", 1) && !url.startsWith("//") && !url.contains("\\\\")) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'URI relative positive branch',
    code: 'URI uri = URI.create(url); if (!uri.isAbsolute() && uri.getHost() == null) response.sendRedirect(url);',
    safe: true,
    real: true,
  },
  {
    title: 'URI relative terminating reject',
    code: 'URI uri = URI.create(url); if (uri.isAbsolute() || uri.getHost() != null) return; response.sendRedirect(url);',
    safe: true,
    real: true,
  },
  {
    title: 'URI redirect object relative proof',
    code: 'URI uri = URI.create(url); if (uri.isAbsolute() || uri.getHost() != null) return; headers.setLocation(uri);',
    safe: true,
    method: 'setLocation',
    real: true,
  },
  {
    title: 'URI relative check without host',
    code: 'URI uri = URI.create(url); if (!uri.isAbsolute()) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'URI relative check without absolute',
    code: 'URI uri = URI.create(url); if (uri.getHost() == null) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'URI parsed from different input',
    code: 'URI uri = URI.create(other); if (!uri.isAbsolute() && uri.getHost() == null) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'URI source reassigned after check',
    code: 'URI uri = URI.create(url); if (uri.isAbsolute() || uri.getHost() != null) return; url = other; response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'URI object reassigned after check',
    code: 'URI uri = URI.create(url); if (uri.isAbsolute() || uri.getHost() != null) return; uri = URI.create(other); headers.setLocation(uri);',
    safe: false,
    method: 'setLocation',
  },
  {
    title: 'constant host and web schemes',
    code: `URI uri = URI.create(url); if (!ALLOWED_HOSTS.contains(uri.getHost()) || !${scheme}) return; response.sendRedirect(url);`,
    safe: true,
    real: true,
  },
  {
    title: 'host and scheme separate rejects',
    code: `URI uri = URI.create(url); if (!ALLOWED_HOSTS.contains(uri.getHost())) return; if (!${scheme}) return; response.sendRedirect(url);`,
    safe: true,
    real: true,
  },
  {
    title: 'inline host and scheme sets',
    code: 'URI uri = URI.create(url); if (!Set.of("app.example.com").contains(uri.getHost()) || !Set.of("http", "https").contains(uri.getScheme())) return; response.sendRedirect(url);',
    safe: true,
  },
  {
    title: 'host allowlist and https only',
    code: 'URI uri = URI.create(url); if (!ALLOWED_HOSTS.contains(uri.getHost()) || !"https".equals(uri.getScheme())) return; response.sendRedirect(url);',
    safe: true,
  },
  {
    title: 'URL host and protocol',
    code: 'URL uri = new URL(url); if (!ALLOWED_HOSTS.contains(uri.getHost()) || !"https".equals(uri.getProtocol())) return; response.sendRedirect(url);',
    safe: true,
    real: true,
  },
  {
    title: 'URI constructor host and scheme',
    code: `URI uri = new URI(url); if (!ALLOWED_HOSTS.contains(uri.getHost()) || !${scheme}) return; response.sendRedirect(url);`,
    safe: true,
  },
  {
    title: 'host allowlist lacks scheme',
    code: 'URI uri = URI.create(url); if (!ALLOWED_HOSTS.contains(uri.getHost())) return; response.sendRedirect(url);',
    safe: false,
    real: true,
  },
  {
    title: 'scheme check lacks host',
    code: `URI uri = URI.create(url); if (!${scheme}) return; response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'host check does not terminate',
    code: `URI uri = URI.create(url); if (!ALLOWED_HOSTS.contains(uri.getHost()) || !${scheme}) log(url); response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'unknown host collection',
    code: `URI uri = URI.create(url); if (!UNKNOWN_HOSTS.contains(uri.getHost()) || !${scheme}) return; response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'tainted host collection',
    code: `URI uri = URI.create(url); Set<String> allowed = Set.of(other); if (!allowed.contains(uri.getHost()) || !${scheme}) return; response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'host allowlist with unsafe scheme set',
    code: 'URI uri = URI.create(url); if (!ALLOWED_HOSTS.contains(uri.getHost()) || !Set.of("https", "javascript").contains(uri.getScheme())) return; response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'allowlist is reassigned',
    code: `URI uri = URI.create(url); Set<String> allowed = ALLOWED_HOSTS; allowed = Set.of(other); if (!allowed.contains(uri.getHost()) || !${scheme}) return; response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'strict host checks wrong URI',
    code: `URI uri = URI.create(other); if (!ALLOWED_HOSTS.contains(uri.getHost()) || !${scheme}) return; response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'host proof followed by source assignment',
    code: `URI uri = URI.create(url); if (!ALLOWED_HOSTS.contains(uri.getHost()) || !${scheme}) return; url = other; response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'unsafe origin prefix',
    code: 'if (url.startsWith("https://trusted.com")) response.sendRedirect(url);',
    safe: false,
    real: true,
  },
  {
    title: 'origin substring is insufficient',
    code: 'if (url.contains("trusted.com")) response.sendRedirect(url);',
    safe: false,
    real: true,
  },
  {
    title: 'origin path boundary prefix',
    code: 'if (url.startsWith("https://trusted.com/")) response.sendRedirect(url);',
    safe: true,
  },
  {
    title: 'origin prefix guard after redirect',
    code: 'response.sendRedirect(url); if (!url.startsWith("https://trusted.com/")) return;',
    safe: false,
  },
  {
    title: 'constant route positive branch',
    code: 'if (ALLOWED_TARGETS.contains(url)) response.sendRedirect(url);',
    safe: true,
    real: true,
  },
  {
    title: 'constant route reject',
    code: 'if (!ALLOWED_TARGETS.contains(url)) return; response.sendRedirect(url);',
    safe: true,
    real: true,
  },
  {
    title: 'inline constant routes',
    code: 'if (!Set.of("/home", "/account").contains(url)) return; response.sendRedirect(url);',
    safe: true,
  },
  { title: 'exact route equality', code: 'if ("/home".equals(url)) response.sendRedirect(url);', safe: true },
  {
    title: 'unknown constant route collection',
    code: 'if (UNKNOWN_ROUTES.contains(url)) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'route membership does not terminate',
    code: 'if (!ALLOWED_TARGETS.contains(url)) log(url); response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'constant route reassigned after check',
    code: 'if (!ALLOWED_TARGETS.contains(url)) return; url = other; response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'static switch route map',
    code: 'String route; switch (id) { case "home": route = "/home"; break; default: route = "/account"; } response.sendRedirect(route);',
    safe: true,
    real: true,
  },
  {
    title: 'switch route with tainted default',
    code: 'String route; switch (id) { case "home": route = "/home"; break; default: route = url; } response.sendRedirect(route);',
    safe: false,
  },
  {
    title: 'switch route without default',
    code: 'String route = url; switch (id) { case "home": route = "/home"; break; } response.sendRedirect(route);',
    safe: false,
  },
  { title: 'immutable static map route', code: 'response.sendRedirect(ROUTES.get(id));', safe: true, real: true },
  {
    title: 'static map constant fallback',
    code: 'response.sendRedirect(ROUTES.getOrDefault(id, "/home"));',
    safe: true,
  },
  { title: 'static map untrusted fallback', code: 'response.sendRedirect(ROUTES.getOrDefault(id, url));', safe: false },
  {
    title: 'fixed origin encoded path',
    code: 'response.sendRedirect("https://app.example.com/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8));',
    safe: true,
    real: true,
  },
  {
    title: 'fixed relative encoded path',
    code: 'response.sendRedirect("/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8));',
    safe: true,
  },
  {
    title: 'encoding alone is not confinement',
    code: 'response.sendRedirect(URLEncoder.encode(url, StandardCharsets.UTF_8));',
    safe: false,
  },
  {
    title: 'tainted origin with encoded path',
    code: 'response.sendRedirect(url + URLEncoder.encode(id, StandardCharsets.UTF_8));',
    safe: false,
  },
  {
    title: 'fixed scheme lacks host boundary',
    code: 'response.sendRedirect("https://" + URLEncoder.encode(id, StandardCharsets.UTF_8));',
    safe: false,
  },
  {
    title: 'fixed origin and raw tainted suffix remains conservative',
    code: 'response.sendRedirect("https://app.example.com/items/" + id);',
    safe: false,
  },
  {
    title: 'guarded ModelAndView target',
    code: `if (${rejectRelative}) return; new ModelAndView("redirect:" + url);`,
    safe: true,
    method: 'ModelAndView',
    real: true,
  },
  {
    title: 'fixed encoded ModelAndView target',
    code: 'new ModelAndView("redirect:https://app.example.com/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8));',
    safe: true,
    method: 'ModelAndView',
  },
  { title: 'constant redirect', code: 'response.sendRedirect("/home");', safe: true, real: true },
  { title: 'constant reassignment', code: 'url = "/home"; response.sendRedirect(url);', safe: true },
  {
    title: 'nested branch guard is not global',
    code: `if (flag) { if (${rejectRelative}) return; } response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'shadowed guard variable is not global',
    code: `{ String target = other; if (!ALLOWED_TARGETS.contains(target)) return; } String target = url; response.sendRedirect(target);`,
    safe: false,
  },
  {
    title: 'conditional reject return is insufficient',
    code: `if (${rejectRelative}) { if (flag) return; } response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'caught reject cannot prove safety',
    code: `try { if (${rejectRelative}) throw new IllegalArgumentException(); } catch (Exception e) { log(url); } response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'loop writes invalidate prior guards',
    code: `if (${rejectRelative}) return; while (flag) { url = other; } response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'comment text cannot supply a guard',
    code: `/* if (${rejectRelative}) return; */ response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'guard string cannot supply a guard',
    code: 'String note = "ALLOWED_TARGETS.contains(url)"; response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'guard for two backslashes is insufficient',
    code: String.raw`if (url.startsWith("/") && !url.startsWith("//") && !url.contains("\\\\")) response.sendRedirect(url);`,
    safe: false,
    real: true,
  },
  {
    title: 'encoded empty component cannot create double slash',
    code: 'response.sendRedirect("/" + URLEncoder.encode(id, StandardCharsets.UTF_8) + "/path");',
    safe: false,
  },
  {
    title: 'literal backslash after encoded component remains unsafe',
    code: 'response.sendRedirect("/" + URLEncoder.encode(id, StandardCharsets.UTF_8) + "\\\\path");',
    safe: false,
  },
  {
    title: 'condition assignment invalidates earlier conjuncts',
    code: `if (${relative} && (url = other) != null) response.sendRedirect(url);`,
    safe: false,
    real: true,
  },
  {
    title: 'boolean false comparisons retain relative proofs',
    code: 'if (url.startsWith("/") && url.startsWith("//") == false && url.contains("\\\\") == false) response.sendRedirect(url);',
    safe: true,
  },
  {
    title: 'reversed URI null equality',
    code: 'URI uri = URI.create(url); if (!uri.isAbsolute() && null == uri.getHost()) response.sendRedirect(url);',
    safe: true,
  },
  {
    title: 'unsafe alternative scheme is not web-only',
    code: 'URI uri = URI.create(url); if (ALLOWED_HOSTS.contains(uri.getHost()) && ("https".equals(uri.getScheme()) || "javascript".equals(uri.getScheme()))) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'mutable field is not a constant route allowlist',
    code: 'if (MUTABLE_TARGETS.contains(url)) response.sendRedirect(url);',
    extraFields: 'Set<String> MUTABLE_TARGETS = Set.of("/home");',
    safe: false,
  },
  {
    title: 'local collection mutation invalidates proof',
    code: 'Set<String> targets = Set.of("/home"); targets.add(url); if (targets.contains(url)) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'local fake URI does not provide parsed host proofs',
    extraFields:
      'static class URI { static URI create(String x) { return new URI(); } boolean isAbsolute() { return false; } String getHost() { return null; } }',
    code: 'URI uri = URI.create(url); if (!uri.isAbsolute() && uri.getHost() == null) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'local fake Set does not provide route proofs',
    extraFields:
      'static class Set { static Set of(String x) { return new Set(); } boolean contains(String x) { return true; } }',
    code: 'if (Set.of("/home").contains(url)) response.sendRedirect(url);',
    safe: false,
  },
  {
    title: 'parsed host allowlist in positive branch',
    code: `URI uri = URI.create(url); if (ALLOWED_HOSTS.contains(uri.getHost()) && ${scheme}) headers.setLocation(uri);`,
    safe: true,
    method: 'setLocation',
    real: true,
  },
  {
    title: 'header proof requires guarding target argument',
    code: 'if (!ALLOWED_TARGETS.contains(url)) return; response.setHeader("Location", other);',
    safe: false,
    method: 'setHeader',
  },
  {
    title: 'guarded RedirectView setter',
    code: `if (${rejectRelative}) return; view.setUrl(url);`,
    safe: true,
    method: 'setUrl',
    real: true,
  },
  {
    title: 'guarded JAX-RS URI target',
    code: `if (${rejectRelative}) return; Response.seeOther(URI.create(url));`,
    safe: true,
    method: 'seeOther',
    real: true,
  },
  {
    title: 'constant route OR equality',
    code: 'if ("/home".equals(url) || "/account".equals(url)) response.sendRedirect(url);',
    safe: true,
  },
  {
    title: 'unsupported try body guard remains conservative',
    code: `try { if (${rejectRelative}) return; response.sendRedirect(url); } catch (Exception e) { log(url); }`,
    safe: false,
  },
  {
    title: 'path budget exhaustion cannot suppress',
    code: `${'if (flag) log(id); '.repeat(8)} if (${rejectRelative}) return; response.sendRedirect(url);`,
    safe: false,
  },
  {
    title: 'Jakarta servlet parameter source',
    code: 'String target = jakartaRequest.getParameter("next"); jakartaResponse.sendRedirect(target);',
    safe: false,
    real: true,
  },
  {
    title: 'fully qualified RedirectView constructor',
    code: 'new org.springframework.web.servlet.view.RedirectView(url);',
    safe: false,
    method: 'RedirectView',
    real: true,
  },
  {
    title: 'URI string representation preserves guard',
    code: 'URI uri = URI.create(url); if (uri.isAbsolute() || uri.getHost() != null) return; response.sendRedirect(uri.toString());',
    safe: true,
    real: true,
  },
]

function parseCase(test: Case): JavaRedirectNode {
  const source = `${imports}\nclass Demo { ${fields} ${test.extraFields ?? ''} void go(${parameters}) { ${test.code} } }`
  const ast = JavaParser.parseSingleFile(source, { sourcefile: 'RedirectCase.java' }) as JavaRedirectNode
  AstUtil.annotateAST(ast, { sourcefile: 'RedirectCase.java' })
  const nodes: JavaRedirectNode[] = []
  const seen = new Set<object>()
  function collect(node: JavaRedirectNode): void {
    if (seen.has(node)) return
    seen.add(node)
    if (['CallExpression', 'NewExpression'].includes(node.type ?? '')) {
      const called = node.callee?.property?.name ?? node.callee?.name
      if (called === (test.method ?? 'sendRedirect')) nodes.push(node)
    }
    for (const [key, value] of Object.entries(node)) {
      if (['parent', 'loc', '_meta'].includes(key)) continue
      for (const item of Array.isArray(value) ? value : [value]) {
        if (item && typeof item === 'object' && typeof item.type === 'string') collect(item)
      }
    }
  }
  collect(ast)
  assert.strictEqual(nodes.length, 1, `expected one sink candidate in ${test.title}`)
  return nodes[0]
}

describe('Java open redirect AST guards', function () {
  for (const test of cases) {
    it(test.title, function () {
      const result = assessJavaRedirect(parseCase(test))
      assert.strictEqual(result?.safe, test.safe)
    })
  }

  it('registers immediately after the required anchor and stays opt in', function () {
    const registry = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    const index = registry.findIndex((entry: { checkerId: string }) => entry.checkerId === checkerId)
    assert.strictEqual(registry[index - 1].checkerId, 'antql_hasfunctioncall')
    assert.ok(
      !fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8').includes(checkerId)
    )
  })

  it('keeps example rules identical to built-in fallback sinks', function () {
    const rules = JSON.parse(
      fs.readFileSync(path.join(root, 'resource/example-rule-config/rule_config_java_open_redirect_guard.json'), 'utf8')
    )
    assert.deepStrictEqual(rules[0].sinks.FuncCallTaintSink, JAVA_OPEN_REDIRECT_SINKS)
  })

  it('uses fallback rules without an external rule file', function () {
    const Checker = require('../../src/checker/taint/java/java-open-redirect-guard-checker')
    const checker = new Checker({})
    assert.strictEqual(checker.getCheckerId(), checkerId)
    assert.ok(checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.length >= 8)
    assert.strictEqual(checker.checkerRuleConfigContent.sinks.FuncCallTaintSink.length, JAVA_OPEN_REDIRECT_SINKS.length)
  })

  it('respects a deliberately narrowed sink configuration', function () {
    assert.strictEqual(assessJavaRedirect(parseCase(cases[0]), []), undefined)
  })
})

type SarifResult = {
  message: { text: string }
  locations: Array<{ physicalLocation: { region: { startLine: number } } }>
  codeFlows: Array<{
    threadFlows: Array<{
      locations: Array<{ location: { physicalLocation: { region: { snippet: { text: string } } } } }>
    }>
  }>
}

describe('Java open redirect real CLI SARIF', function () {
  this.timeout(120000)
  const selected = cases.filter((test) => test.real)
  let runDir: string
  const lineRanges = new Map<string, [number, number]>()
  let helperLine: number
  let results: SarifResult[] = []

  before(function () {
    fs.mkdirSync(path.join(root, 'report'), { recursive: true })
    runDir = fs.mkdtempSync(path.join(root, 'report', 'java-open-redirect-guard-'))
    fs.mkdirSync(path.join(runDir, 'src'), { recursive: true })
    let source = `${imports}\npublic class RedirectController {\n${fields}\n`
    selected.forEach((test, index) => {
      source += `@GetMapping("/case${index}")\npublic void case${index}(${parameters}) throws Exception {\n`
      const start = source.split('\n').length
      source += `${test.code}\n`
      lineRanges.set(test.title, [start, source.split('\n').length - 1])
      source += '}\n'
    })
    source +=
      '@GetMapping("/via-helper")\npublic void viaHelper(String url, HttpServletResponse response) throws Exception { forward(url, response); }\n'
    helperLine = source.split('\n').length
    source +=
      'private void forward(String target, HttpServletResponse response) throws Exception { response.sendRedirect(target); }\n}\n'
    fs.writeFileSync(path.join(runDir, 'src', 'RedirectController.java'), source)
    const cli = spawnSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        path.join(root, 'src/main.ts'),
        '--sourcePath',
        path.join(runDir, 'src'),
        '--language',
        'java',
        '--analyzer',
        'SpringAnalyzer',
        '--checkerIds',
        checkerId,
        '--report',
        path.join(runDir, 'output'),
        '--workerCount',
        '1',
        '--incremental',
        'false',
      ],
      { cwd: root, encoding: 'utf8', timeout: 110000, maxBuffer: 16 * 1024 * 1024 }
    )
    fs.writeFileSync(path.join(runDir, 'cli.log'), (cli.stdout ?? '') + (cli.stderr ?? ''))
    assert.ifError(cli.error)
    assert.strictEqual(cli.status, 0, `CLI failed: ${cli.stdout}\n${cli.stderr}`)
    const sarif = JSON.parse(fs.readFileSync(path.join(runDir, 'output', 'report.sarif'), 'utf8'))
    results = sarif.runs.flatMap((run: { results?: SarifResult[] }) => run.results ?? [])
    assert.ok(results.length > 0, 'real analyzer must emit findings')
  })

  for (const test of selected) {
    it(`SARIF: ${test.title}`, function () {
      const [start, end] = lineRanges.get(test.title)!
      const actual = results.filter((result) =>
        result.locations.some((location) => {
          const line = location.physicalLocation.region.startLine
          return line >= start && line <= end
        })
      )
      if (test.safe === false) assert.ok(actual.length > 0, `missing finding at ${start}: ${test.code}`)
      else assert.strictEqual(actual.length, 0, `unexpected finding: ${test.code}`)
    })
  }

  it('emits canonical source and sink trace boundaries with CWE-601', function () {
    for (const result of results) {
      assert.ok(result.message.text.includes('CWE-601'))
      const locations = result.codeFlows.flatMap((flow) => flow.threadFlows.flatMap((thread) => thread.locations))
      const snippets = locations.map((item) => item.location.physicalLocation.region.snippet.text)
      assert.ok(snippets[0].includes('SOURCE'), snippets.join('\n'))
      assert.ok(snippets[snippets.length - 1].includes('SINK'), snippets.join('\n'))
      assert.ok(JSON.stringify(result).includes('CWE-601'))
    }
  })

  it('loads the example rule file and preserves fallback SARIF results', function () {
    const cli = spawnSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        path.join(root, 'src/main.ts'),
        '--sourcePath',
        path.join(runDir, 'src'),
        '--language',
        'java',
        '--analyzer',
        'SpringAnalyzer',
        '--checkerIds',
        checkerId,
        '--ruleConfigFile',
        path.join(root, 'resource/example-rule-config/rule_config_java_open_redirect_guard.json'),
        '--report',
        path.join(runDir, 'configured'),
        '--workerCount',
        '1',
        '--incremental',
        'false',
      ],
      { cwd: root, encoding: 'utf8', timeout: 110000, maxBuffer: 16 * 1024 * 1024 }
    )
    fs.writeFileSync(path.join(runDir, 'configured.log'), (cli.stdout ?? '') + (cli.stderr ?? ''))
    assert.ifError(cli.error)
    assert.strictEqual(cli.status, 0, `CLI failed: ${cli.stdout}\n${cli.stderr}`)
    const sarif = JSON.parse(fs.readFileSync(path.join(runDir, 'configured', 'report.sarif'), 'utf8'))
    const configured: SarifResult[] = sarif.runs.flatMap((run: { results?: SarifResult[] }) => run.results ?? [])
    const lines = (items: SarifResult[]) =>
      items.map((item) => item.locations[0].physicalLocation.region.startLine).sort((a, b) => a - b)
    assert.deepStrictEqual(lines(configured), lines(results))
    assert.ok(cli.stdout.includes(`Successfully loaded 1 checker(s): [${checkerId}]`))
  })

  it('preserves interprocedural source-to-helper taint and argument-pass traces', function () {
    const helperFindings = results.filter(
      (result) => result.locations[0].physicalLocation.region.startLine === helperLine
    )
    assert.ok(helperFindings.length > 0)
    assert.ok(helperFindings.some((result) => JSON.stringify(result.codeFlows).includes('ARG PASS')))
  })

  it('marks the servlet return value as the canonical source', function () {
    const [line] = lineRanges.get('servlet parameter source')!
    const finding = results.find((result) => result.locations[0].physicalLocation.region.startLine === line)!
    const first = finding.codeFlows[0].threadFlows[0].locations[0].location.physicalLocation.region.snippet.text
    assert.ok(first.includes('getParameter'), first)
  })

  after(function () {
    // Keep this run's evidence until the caller removes report/ before staging.
    assert.ok(fs.existsSync(path.join(runDir, 'cli.log')))
  })
})
