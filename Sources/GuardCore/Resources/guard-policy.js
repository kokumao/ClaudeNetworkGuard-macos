/* This is the production policy, also executed by Node tests. No network or IO. */
(function (root) {
  "use strict";
  function ipv4(s) {
    return typeof s === "string" && /^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(s) &&
      s.split(".").every(function (n) { return Number(n) <= 255; });
  }
  function publicIPv4(s) {
    if (!ipv4(s)) return false;
    var p = s.split(".").map(Number);
    return !(p[0] === 0 || p[0] === 10 || p[0] === 127 || p[0] >= 224 ||
      (p[0] === 169 && p[1] === 254) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||
      (p[0] === 192 && p[1] === 0 && (p[2] === 0 || p[2] === 2)) ||
      (p[0] === 198 && (p[1] === 18 || p[1] === 19 || (p[1] === 51 && p[2] === 100))) ||
      (p[0] === 203 && p[1] === 0 && p[2] === 113));
  }
  function finite(n) { return typeof n === "number" && isFinite(n); }
  function validateConfiguration(c) {
    var errors = [];
    if (!c || typeof c !== "object") return {valid:false, errors:["configuration_missing"]};
    if (c.version !== 1) errors.push("configuration_version");
    if (!/^utun[0-9]+$/.test(c.interfaceName || "")) errors.push("vpn_interface_required");
    if (!publicIPv4(c.expectedPublicIP)) errors.push("public_ipv4_required");
    if (c.leaseSeconds !== 15 || c.probeSeconds !== 5 || c.countryMaxAgeSeconds !== 300)
      errors.push("unsupported_intervals");
    return {valid:errors.length === 0, errors:errors};
  }
  function classifyIdentity(identity) {
    if (!identity || identity.resolved !== true || typeof identity.path !== "string" ||
        identity.path[0] !== "/" || /[\x00-\x1f]/.test(identity.path)) return "unknown";
    var path = identity.path.toLowerCase(), base = path.split("/").pop();
    var signing = String(identity.signingIdentifier || "").toLowerCase();
    if (/(^|\/)claude(?: code)?\.app(\/|$)/.test(path) ||
        /(^|\/)claude(?:-code|-mem)?(\/|$)/.test(path) ||
        /^(com\.anthropic\.(claude|claudecode))(\.|$)/.test(signing) ||
        /^(claude|claude-code|claude-mem|claude-mem-worker|chroma-mcp|headroom|node|nodejs|bun|uv|uvx|python(?:w|\d+(?:\.\d+)*)?)$/.test(base))
      return "protected";
    return "other";
  }
  function health(c, s, now) {
    var config = validateConfiguration(c);
    if (!config.valid) return {allowed:false, reason:config.errors[0]};
    if (!s || s.interfaceUp !== true || s.interfaceName !== c.interfaceName ||
        !Number.isInteger(s.interfaceIndex) || s.interfaceIndex <= 0)
      return {allowed:false, reason:"vpn_unavailable"};
    if (!finite(now) || !finite(s.verifiedAt) || !finite(s.countryVerifiedAt) ||
        now < s.verifiedAt || now < s.countryVerifiedAt)
      return {allowed:false, reason:"unverified_clock"};
    if (s.verifiedAt <= 0 || now - s.verifiedAt >= c.leaseSeconds)
      return {allowed:false, reason:"lease_expired"};
    if (s.countryVerifiedAt <= 0 || now - s.countryVerifiedAt >= c.countryMaxAgeSeconds)
      return {allowed:false, reason:"country_expired"};
    if (s.proofInterfaceName !== c.interfaceName || s.proofInterfaceIndex !== s.interfaceIndex)
      return {allowed:false, reason:"interface_changed"};
    if (s.publicIP !== c.expectedPublicIP || s.countryIP !== c.expectedPublicIP)
      return {allowed:false, reason:"unexpected_public_ip"};
    if (!/^[A-Z]{2}$/.test(s.country || "") || s.country === "RU")
      return {allowed:false, reason:"country_denied"};
    return {allowed:true, reason:"vpn_verified"};
  }
  function decideFlow(c, s, now, identity, flow) {
    var kind = classifyIdentity(identity);
    if (kind === "other") return {route:"bypass", reason:"outside_scope"};
    if (kind === "unknown") return {route:"deny", reason:"identity_unresolved"};
    var h = health(c, s, now);
    if (!h.allowed) return {route:"deny", reason:h.reason};
    if (!flow || flow.transport !== "tcp") return {route:"deny", reason:"udp_not_supported"};
    var host = flow.host;
    if (typeof host !== "string" || !host.length) return {route:"deny", reason:"invalid_endpoint"};
    var loop = host === "::1" || (ipv4(host) && host.split(".")[0] === "127");
    if (flow.isBound === true && flow.boundInterface !== c.interfaceName &&
        !(loop && flow.boundInterface === "lo0")) return {route:"deny", reason:"bound_interface_denied"};
    return {route:loop ? "loopback" : "vpn", reason:h.reason};
  }
  var api = {validateConfiguration:validateConfiguration, classifyIdentity:classifyIdentity,
    health:health, decideFlow:decideFlow};
  root.GuardPolicy = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
}(typeof globalThis !== "undefined" ? globalThis : this));
