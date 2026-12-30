import assert from "node:assert/strict";
import { test } from "node:test";
import { normalizeIpAcl } from "../src/app/api/apps/access-config";
import { checkIpAcl } from "../src/lib/waf/access";
import { matchesIp, normalizeMappedIp } from "../src/lib/waf/ip-range";
import { executeOperator } from "../src/lib/waf/operators";

test("IPv6 压缩、补零与精确地址，ACL 和 @ipMatch 结果一致", () => {
  const cases: [string, string, boolean][] = [
    ["2001:db8::1", "2001:0DB8:0000:0:0:0:0:1", true],
    ["2001:db8::/64", "2001:db8::f", true],
    ["2001:db8::/64", "2001:db8:1::f", false],
    ["2001:db8::/33", "2001:db8:7fff::1", true],
    ["2001:db8::/33", "2001:db8:8000::1", false],
    ["2001:db8::/127", "2001:db8::1", true],
    ["2001:db8::/127", "2001:db8::2", false],
    ["2001:db8::1/128", "2001:db8::2", false],
    ["::/0", "2001:db8::1", true],
    ["::/0", "192.0.2.1", false],
    ["0.0.0.0/0", "2001:db8::1", false],
    ["192.0.2.1/25", "192.0.2.127", true],
    ["192.0.2.1/25", "192.0.2.128", false],
  ];
  for (const [rule, ip, expected] of cases) {
    assert.equal(checkIpAcl({ allow: [rule] }, ip) === "allow", expected, rule);
    assert.equal(executeOperator("@ipmatch", rule, ip).matched, expected, rule);
  }
});

test("IPv4 映射统一处理，拒绝优先于允许，规则支持多项", () => {
  const acl = { allow: ["192.0.2.0/24"], deny: ["192.0.2.1"] };
  for (const ip of ["::ffff:192.0.2.1", "::FFFF:C000:201", "0:0:0:0:0:ffff:c000:0201"]) {
    assert.equal(normalizeMappedIp(ip), "192.0.2.1");
    assert.equal(checkIpAcl(acl, ip), "deny");
    assert.equal(matchesIp("2001:db8::1, 192.0.2.1", ip), true);
  }
  assert.equal(matchesIp("::ffff:192.0.2.0/120", "192.0.2.2"), true);
  assert.equal(checkIpAcl(acl, "192.0.2.2"), "allow");
  assert.equal(checkIpAcl(acl, "192.0.3.1"), "deny");
});

test("保存前拒绝越界地址、非法前缀和不完整的 CIDR，运行时不匹配非法规则", () => {
  for (const rule of ["999.0.2.4", "192.0.2.0/33", "192.0.2.0/", "192.0.2.0/1/2", "2001::db8::", "2001:db8::/129", "abc", "192.0.2.1/8x"]) {
    assert.equal(typeof normalizeIpAcl({ deny: [rule] }), "string", rule);
    assert.equal(matchesIp([rule], "192.0.2.1"), false);
  }
  assert.deepEqual(normalizeIpAcl({ allow: [" 2001:db8::/64 "] }), { allow: ["2001:db8::/64"], deny: [] });
});
