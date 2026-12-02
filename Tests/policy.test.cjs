"use strict";
const {test} = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const policyFile = path.join(__dirname, "../Sources/GuardCore/Resources/guard-policy.js");
const P = require(policyFile);
const config = () => ({version:2, routingMode:"per-app", dnsServerIPv4:"1.1.1.1", interfaceName:"utun7", expectedPublicIP:"8.8.8.8",
  leaseSeconds:15, probeSeconds:5, countryMaxAgeSeconds:300});
const state = () => ({interfaceUp:true, interfaceName:"utun7", interfaceIndex:17,
  proofInterfaceName:"utun7", proofInterfaceIndex:17, verifiedAt:100, countryVerifiedAt:100,
  publicIP:"8.8.8.8", countryIP:"8.8.8.8", country:"IE"});
const identity = (path = "/usr/local/bin/node") => ({resolved:true, path, signingIdentifier:""});
const flow = {transport:"tcp", host:"example.com", port:443};
function decide(c = config(), s = state(), now = 101, i = identity(), f = flow) {
  return P.decideMappedFlow(c, s, now, f);
}
test("valid pin and tunnel configuration", () => assert.equal(P.validateConfiguration(config()).valid, true));
for (const ip of ["", "RU", "1.2.3", "001.2.3.4", "256.1.1.1", "127.0.0.1", "10.0.0.1", "172.16.0.1",
  "192.168.1.1", "100.64.0.1", "169.254.1.1", "224.0.0.1", "203.0.113.1", "198.51.100.1", "::1"]) {
  test(`invalid or non-public pin ${JSON.stringify(ip)}`, () => {
    assert.equal(P.validateConfiguration({...config(), expectedPublicIP:ip}).valid, false);
  });
}
for (const name of ["", "en0", "lo0", "utun", "utun1\n", "/dev/utun1"]) {
  test(`reject non-tunnel interface ${JSON.stringify(name)}`, () => {
    assert.equal(P.validateConfiguration({...config(), interfaceName:name}).valid, false);
  });
}
test("interval tampering is rejected", () => assert.equal(P.validateConfiguration({...config(), leaseSeconds:900}).valid, false));
for (const target of ["/Applications/Claude.app/Contents/MacOS/Claude", "/Applications/Claude Code.app/Contents/Helpers/helper",
  "/opt/homebrew/bin/claude", "/opt/homebrew/bin/node", "/usr/local/bin/bun", "/usr/bin/python3",
  "/opt/python/bin/python3.13", "/usr/local/bin/uv", "/usr/local/bin/uvx", "/opt/bin/chroma-mcp", "/opt/bin/headroom"]) {
  test(`cover ${target}`, () => assert.equal(P.classifyIdentity(identity(target)), "protected"));
}
test("signed Anthropic helper outside app directory", () => {
  assert.equal(P.classifyIdentity({...identity("/tmp/helper"), signingIdentifier:"com.anthropic.claude.helper"}), "protected");
});
test("similar names are not automatically trusted as protected identities", () => {
  assert.equal(P.classifyIdentity(identity("/Applications/NotClaude.app/Contents/MacOS/NotClaude")), "other");
});
test("other identifiable programs are outside the discovery scope", () => {
  assert.equal(P.classifyIdentity(identity("/usr/bin/safari")), "other");
});
for (const i of [undefined, {}, {resolved:true}, {resolved:true,path:"node"}, identity("/tmp/a\u0000node")]) {
  test(`unresolved catalog identity ${JSON.stringify(i)}`, () => assert.equal(P.classifyIdentity(i), "unknown"));
}
test("verified TCP uses VPN", () => assert.equal(decide().route, "vpn"));
test("binding to physical interface is denied even with healthy VPN", () => {
  assert.equal(decide(config(), state(), 101, identity(), {...flow,isBound:true,boundInterface:"en0"}).reason, "bound_interface_denied");
});
test("binding to another tunnel is denied", () => {
  assert.equal(decide(config(), state(), 101, identity(), {...flow,isBound:true,boundInterface:"utun8"}).route, "deny");
});
test("binding to the selected tunnel is accepted", () => {
  assert.equal(decide(config(), state(), 101, identity(), {...flow,isBound:true,boundInterface:"utun7"}).route, "vpn");
});
test("an unresolved explicit binding is denied", () => {
  assert.equal(decide(config(), state(), 101, identity(), {...flow,isBound:true}).route, "deny");
});
test("loopback explicitly bound to lo0 needs a healthy lease", () => {
  const f = {...flow,host:"::1",isBound:true,boundInterface:"lo0"};
  assert.equal(decide(config(), state(), 101, identity(), f).route, "loopback");
  assert.equal(decide(config(), state(), 115, identity(), f).route, "deny");
});
test("no physical route is ever produced for a protected flow", () => {
  for (const host of ["example.com", "1.1.1.1", "192.168.1.1", "fe80::1", "::ffff:127.0.0.1", "localhost"]) {
    assert.equal(decide(config(), state(), 101, identity(), {...flow,host}).route, "vpn");
  }
});
for (const host of ["127.0.0.1", "127.4.3.2", "::1"]) {
  test(`literal loopback ${host} requires current healthy lease`, () => {
    const f = {...flow, host};
    assert.equal(decide(config(), state(), 101, identity(), f).route, "loopback");
    assert.equal(decide(config(), state(), 115, identity(), f).route, "deny");
  });
}
const failures = [
  ["offline", {interfaceUp:false}, "vpn_unavailable"],
  ["different interface", {interfaceName:"utun8"}, "vpn_unavailable"],
  ["invalid index", {interfaceIndex:0}, "vpn_unavailable"],
  ["reused name", {interfaceIndex:18}, "interface_changed"],
  ["proof from other tunnel", {proofInterfaceName:"utun8"}, "interface_changed"],
  ["wrong IP", {publicIP:"1.1.1.1"}, "unexpected_public_ip"],
  ["country probe different exit", {countryIP:"1.1.1.1"}, "unexpected_public_ip"],
  ["Russia", {country:"RU"}, "country_denied"],
  ["unknown country", {country:""}, "country_denied"],
  ["malformed country", {country:"ie"}, "country_denied"],
  ["no lease", {verifiedAt:0}, "lease_expired"],
  ["future lease", {verifiedAt:102}, "unverified_clock"],
  ["NaN lease", {verifiedAt:NaN}, "unverified_clock"],
  ["infinite country time", {countryVerifiedAt:Infinity}, "unverified_clock"],
  ["missing country time", {countryVerifiedAt:undefined}, "unverified_clock"]
];
for (const [label, patch, reason] of failures) {
  test(`deny ${label}`, () => assert.deepEqual(decide(config(), {...state(), ...patch}), {route:"deny",reason}));
}
test("lease expiry uses a strict deadline", () => {
  assert.equal(decide(config(), state(), 114.999).route, "vpn");
  assert.equal(decide(config(), state(), 115).reason, "lease_expired");
});
test("country proof has an independent deadline", () => {
  assert.equal(decide(config(), {...state(),verifiedAt:399}, 400).reason, "country_expired");
});
test("negative, missing and nonfinite time fail closed", () => {
  for (const now of [-1, undefined, NaN, Infinity, "101"]) {
    assert.equal(P.decideMappedFlow(config(), state(), now, flow).route, "deny");
  }
});
test("protected UDP/QUIC is denied even with VPN", () => {
  assert.equal(decide(config(), state(), 101, identity(), {transport:"udp",host:"1.1.1.1",port:443}).reason, "udp_not_supported");
});
test("unknown and empty endpoints fail closed", () => {
  for (const host of [undefined, null, ""]) assert.equal(decide(config(), state(), 101, identity(), {...flow,host}).route, "deny");
});
test("lease and reconnect transitions reuse the actual policy", () => {
  let s = state();
  assert.equal(decide(config(), s).route, "vpn");
  s.interfaceUp = false; assert.equal(decide(config(), s).route, "deny");
  s.interfaceUp = true; s.interfaceIndex = 18; assert.equal(decide(config(), s).route, "deny");
  s.proofInterfaceIndex = 18; s.verifiedAt = 120; s.countryVerifiedAt = 120;
  assert.equal(decide(config(), s, 121).route, "vpn");
});
test("policy also loads as a global in a JavaScriptCore-like context", () => {
  const context = vm.createContext({});
  vm.runInContext(fs.readFileSync(policyFile,"utf8"), context);
  assert.equal(context.GuardPolicy.health(config(), state(), 101).allowed, true);
  assert.equal(context.GuardPolicy.decideMappedFlow(config(), {}, 101, flow).route, "deny");
});
test("legacy transparent configuration cannot be accepted", () => {
  assert.equal(P.validateConfiguration({...config(),version:1,routingMode:"transparent"}).valid,false);
});
for (const server of ["localhost","127.0.0.1","10.0.0.1","::1",""]) {
  test(`resolver must be numeric and public: ${server}`, () => assert.equal(P.validateConfiguration({...config(),dnsServerIPv4:server}).valid,false));
}
for (const transport of ["tcp","udp"]) {
  test(`${transport} DNS uses VPN while lease is valid`, () => {
    const f={transport,host:"8.8.8.8",port:53};
    assert.equal(P.decideMappedFlow(config(),state(),101,f).route,"vpn_dns");
    assert.equal(P.decideMappedFlow(config(),state(),115,f).route,"deny");
    assert.equal(P.decideMappedFlow(config(),{...state(),interfaceUp:false},101,f).route,"deny");
    assert.equal(P.decideMappedFlow(config(),{...state(),country:"RU"},101,f).route,"deny");
  });
}
for (const port of [0,65536,-1,null,undefined,"443",NaN,Infinity]) {
  test(`reject invalid mapped port ${String(port)}`, () => assert.equal(P.decideMappedFlow(config(),state(),101,{...flow,port}).route,"deny"));
}
test("mapped helpers and DNS cannot obtain a bypass verdict", () => {
  for(const s of [state(),{}, {...state(),publicIP:"1.1.1.1"}]) {
    for(const f of [flow,{...flow,transport:"udp"},{...flow,port:53}]) {
      assert.notEqual(P.decideMappedFlow(config(),s,101,f).route,"bypass");
    }
  }
});
test("unrecognised network protocols are denied", () => assert.equal(P.decideMappedFlow(config(),state(),101,{...flow,transport:"icmp"}).route,"deny"));
test("control bytes in hostnames are rejected", () => assert.equal(P.decideMappedFlow(config(),state(),101,{...flow,host:"evil\r\nHost: other"}).route,"deny"));
test("renamed Claude Desktop is recognised by its signing identifier", () => assert.equal(P.classifyIdentity({...identity("/Applications/Renamed.app"),signingIdentifier:"com.anthropic.claudefordesktop"}),"protected"));
test("Claude Cowork app is in scope", () => assert.equal(P.classifyIdentity(identity("/Applications/Claude Cowork.app/Contents/MacOS/helper")),"protected"));
test("Clauden app is in scope", () => assert.equal(P.classifyIdentity(identity("/Applications/Clauden.app/Contents/MacOS/Clauden")),"protected"));

for (const country of ["XX", "ZZ", "EU", "QQ"]) {
  test(`unassigned country ${country} is unverified and denied`, () => {
    assert.equal(decide(config(), {...state(), country}).reason, "country_denied");
  });
}
