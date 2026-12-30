import { BlockList, isIP, SocketAddress } from "node:net";

type Family = "ipv4" | "ipv6";
type Range = { address: string; family: Family; prefix: number };

function familyOf(address: string): Family | null {
  if (address.includes("%")) return null;
  const version = isIP(address);
  return version === 4 ? "ipv4" : version === 6 ? "ipv6" : null;
}

/** 同时处理点分、十六进制与展开形式的 IPv4-mapped IPv6。 */
export function normalizeMappedIp(value: string): string {
  const address = value.trim();
  if (!/ffff:/i.test(address) || familyOf(address) !== "ipv6") return address;
  const canonical = new SocketAddress({ address, family: "ipv6" }).address;
  return canonical.startsWith("::ffff:") ? canonical.slice(7) : address;
}

export function parseIpRange(rule: string): Range | null {
  const parts = rule.trim().split("/");
  if (parts.length > 2) return null;
  const [address, bits] = parts;
  const family = familyOf(address);
  if (!family) return null;
  const max = family === "ipv4" ? 32 : 128;
  if (bits !== undefined && (!/^\d{1,3}$/.test(bits) || Number(bits) > max)) return null;
  const prefix = bits === undefined ? max : Number(bits);
  if (family === "ipv6" && prefix >= 96) {
    const mapped = normalizeMappedIp(address);
    if (mapped !== address) return { address: mapped, family: "ipv4", prefix: prefix - 96 };
  }
  return { address, family, prefix };
}

function compileRanges(rules: readonly string[]) {
  // 分开编译两种地址族，避免 IPv6 的 /0 意外匹配 IPv4。
  const lists: Partial<Record<Family, BlockList>> = {};
  for (const item of rules) {
    const range = parseIpRange(item);
    if (!range) continue;
    const { family, address, prefix } = range;
    const list = lists[family] ??= new BlockList();
    list.addSubnet(address, prefix, family);
  }
  return lists;
}

// 应用目录每次热更新都返回新的配置数组，旧数组释放时缓存可一同回收。
const appRanges = new WeakMap<readonly string[], ReturnType<typeof compileRanges>>();
const operatorRanges = new Map<string, ReturnType<typeof compileRanges>>();

export function matchesIp(rules: readonly string[] | string, clientIp: string): boolean {
  if (!rules.length) return false;
  const address = normalizeMappedIp(clientIp);
  const family = familyOf(address);
  if (!family) return false;
  let lists;
  if (typeof rules === "string") {
    lists = operatorRanges.get(rules);
    if (!lists) {
      lists = compileRanges(rules.split(/[,\s]+/));
      if (operatorRanges.size >= 256) {
        const first = operatorRanges.keys().next();
        if (!first.done) operatorRanges.delete(first.value);
      }
      operatorRanges.set(rules, lists);
    }
  } else {
    lists = appRanges.get(rules);
    if (!lists) {
      lists = compileRanges(rules);
      appRanges.set(rules, lists);
    }
  }
  return lists[family]?.check(address, family) ?? false;
}
