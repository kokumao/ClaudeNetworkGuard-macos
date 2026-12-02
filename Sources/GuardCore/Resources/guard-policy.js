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
    if (c.version !== 2 || c.routingMode !== "per-app") errors.push("configuration_version");
    if (!/^utun[0-9]+$/.test(c.interfaceName || "")) errors.push("vpn_interface_required");
    if (!publicIPv4(c.expectedPublicIP)) errors.push("public_ipv4_required");
    if (!publicIPv4(c.dnsServerIPv4)) errors.push("numeric_public_dns_required");
    if (c.leaseSeconds !== 15 || c.probeSeconds !== 5 || c.countryMaxAgeSeconds !== 300)
      errors.push("unsupported_intervals");
    return {valid:errors.length === 0, errors:errors};
  }
  function classifyIdentity(identity) {
    if (!identity || identity.resolved !== true || typeof identity.path !== "string" ||
        identity.path[0] !== "/" || /[\x00-\x1f]/.test(identity.path)) return "unknown";
    var path = identity.path.toLowerCase(), base = path.split("/").pop();
    var signing = String(identity.signingIdentifier || "").toLowerCase();
    if (/(^|\/)claude(?:n| code| cowork)?\.app(\/|$)/.test(path) ||
        /(^|\/)claude(?:-code|-mem)?(\/|$)/.test(path) ||
        signing.indexOf("com.anthropic.claude") === 0 || signing === "space.teleopen.clauden" ||
        /^(claude|clauden|claude-code|claude-mem|claude-mem-worker|chroma-mcp|headroom|node|nodejs|bun|uv|uvx|python(?:w|\d+(?:\.\d+)*)?)$/.test(base))
      return "protected";
    return "other";
  }
  // Assigned ISO 3166-1 alpha-2 codes; unknown/reserved placeholders fail closed.
  // Registry: https://www.iso.org/iso-3166-country-codes.html
  var countryCodes = " AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW ";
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
    if (!/^[A-Z]{2}$/.test(s.country || "") || countryCodes.indexOf(" " + s.country + " ") < 0 || s.country === "RU")
      return {allowed:false, reason:"country_denied"};
    return {allowed:true, reason:"vpn_verified"};
  }
  // Every flow delivered to the per-app provider is already claimed by OS rules,
  // including DNS and helpers. An unrecognised helper must never become a bypass.
  function decideMappedFlow(c, s, now, flow) {
    var h = health(c, s, now);
    if (!h.allowed) return {route:"deny", reason:h.reason};
    if (!flow || !Number.isInteger(flow.port) || flow.port < 1 || flow.port > 65535 ||
        typeof flow.host !== "string" || !flow.host.length || /[\x00-\x20]/.test(flow.host))
      return {route:"deny", reason:"invalid_endpoint"};
    if (flow.isBound === true && flow.boundInterface !== c.interfaceName &&
        !(flow.boundInterface === "lo0" && (flow.host === "::1" || (ipv4(flow.host) && flow.host.split(".")[0] === "127"))))
      return {route:"deny", reason:"bound_interface_denied"};
    if (flow.transport !== "tcp" && flow.transport !== "udp") return {route:"deny", reason:"unsupported_transport"};
    if (flow.port === 53) return {route:"vpn_dns", reason:"vpn_verified"};
    if (flow.transport === "udp") return {route:"deny", reason:"udp_not_supported"};
    var loop = flow.host === "::1" || (ipv4(flow.host) && flow.host.split(".")[0] === "127");
    return {route:loop ? "loopback" : "vpn", reason:"vpn_verified"};
  }
  var api = {validateConfiguration:validateConfiguration, classifyIdentity:classifyIdentity,
    health:health, decideMappedFlow:decideMappedFlow};
  root.GuardPolicy = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
}(typeof globalThis !== "undefined" ? globalThis : this));
