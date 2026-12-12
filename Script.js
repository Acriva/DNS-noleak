/*
 * Clash Verge Rev 全局扩展脚本，使用 Mihomo 1.19.27+ 的空组回退功能。
 * 在「订阅 → 全局扩展脚本」粘贴全文。使用规则模式，在客户端打开 IPv6。
 * Windows 使用 TUN 时，在客户端开启虚拟网卡、自动路由和严格路由。
 */
const bootstrap = "https://223.5.5.5/dns-query";
const publicDoh = ["https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"];
const ownerKey = "x-verge-cn-ipv6";
const localTypes = /^(direct|compatible|pass(?:-rule)?|rematch|dns|reject(?:-drop)?)$/i;
const excludedTypes = "Direct|Compatible|Pass|PassRule|Rematch|Dns|Reject|RejectDrop";

function freeName(base, occupied) {
  let name = base;
  for (let n = 2; occupied.has(name); n++) name = base + "-" + n;
  return name;
}

// 只对成员固定、每条分支都能确认的组下结论。动态节点由 Mihomo 在加载时过滤。
function staticGroupMatcher(byName, acceptedNodes) {
  const checked = new Map();
  const visiting = new Set();
  function matches(name) {
    if (acceptedNodes.has(name)) return true;
    if (checked.has(name)) return checked.get(name);
    const g = byName.get(name);
    if (!g || visiting.has(name) || !/^(select|url-test|fallback|load-balance)$/.test(g.type) ||
        !g.proxies || !g.proxies.length || (g.use && g.use.length) || g["include-all"] ||
        g["include-all-proxies"] || g["include-all-providers"] || g.filter ||
        g["exclude-filter"] || g["exclude-type"]) return false;
    visiting.add(name);
    const result = g.proxies.every(matches);
    visiting.delete(name);
    checked.set(name, result);
    return result;
  }
  return matches;
}

// 即便只有一个分支可拒绝或重新匹配，也不能在它前面新增直连规则。
function protectMatch(target, byName, config) {
  const protectedNames = new Set(["REJECT", "REJECT-DROP", "PASS-RULE"]);
  if (!byName.has("GLOBAL")) protectedNames.add("GLOBAL"); // 内置 GLOBAL 包含 REJECT
  const isSpecial = p => /^(reject(?:-drop)?|rematch|dns)$/i.test(p.type);
  const special = config.proxies.filter(isSpecial);
  for (const p of special) protectedNames.add(p.name);
  // 只能检查脚本执行时已知的 payload，远程下载的节点尚不可见。
  const guardedProviders = new Set();
  for (const [name, p] of Object.entries(config["proxy-providers"] || {})) {
    if (Array.isArray(p.payload) && p.payload.some(isSpecial)) guardedProviders.add(name);
  }
  const pending = [target];
  const seen = new Set();
  while (pending.length) {
    const name = pending.pop();
    if (protectedNames.has(name)) return true;
    const g = byName.get(name);
    if (!g || seen.has(name)) continue;
    seen.add(name);
    if (special.length && (g["include-all"] || g["include-all-proxies"])) return true;
    if (guardedProviders.size && (g["include-all"] || g["include-all-providers"] ||
        (g.use || []).some(key => guardedProviders.has(key)))) return true;
    if (g["empty-fallback"]) pending.push(g["empty-fallback"]);
    for (const member of g.proxies || []) pending.push(member);
  }
  return false;
}

function applyRouting(config, directName, oldDirectName, byName) {
  const input = config.rules || [];
  const rules = input.slice();
  let end = input.length;
  let hasPrivate = false;
  let hasChina = false;
  const relevant = /^\s*(?:MATCH|GEOIP|GEOSITE)\s*,/i;
  for (let i = 0; i < input.length; i++) {
    if (!relevant.test(input[i])) continue;
    const fields = input[i].split(",").map(s => s.trim());
    const type = fields[0].toUpperCase();
    if (type === "MATCH") {
      if (fields[1] === "PASS") continue;
      // 组内 PASS 或不支持 UDP 的节点会让内核继续检查后面的规则。
      if (i !== input.length - 1 || protectMatch(fields[1], byName, config)) return rules;
      end = i;
      break;
    }
    const value = (fields[1] || "").toLowerCase();
    const target = fields[2];
    // 目的地为中国且原本直连才改出口；保留 src、逻辑规则和大小写有区别的自定义组名。
    if ((type === "GEOIP" || type === "GEOSITE") && value === "cn" &&
        (target === "DIRECT" || (oldDirectName && oldDirectName !== directName && target === oldDirectName)) &&
        fields.slice(3).every(p => p === "no-resolve")) {
      fields[2] = directName;
      rules[i] = fields.join(",");
    }
    if (type === "GEOSITE") {
      if (value === "private") hasPrivate = true;
      if (value === "cn") hasChina = true;
    }
  }

  const fallback = [];
  if (!hasPrivate) fallback.push("GEOSITE,private,DIRECT");
  if (!hasChina) fallback.push("GEOSITE,cn," + directName);
  rules.splice(end, 0, ...fallback);
  return rules;
}

function dnsPolicy(prior, providers) {
  const policy = Object.create(null);
  // Boa 提供 ECMAScript 环境。这里只需要 URL 的主机名，跳过 IP 字面量。
  for (const p of Object.values(providers)) {
    if (p.type !== "http" || !p.url) continue;
    const m = /^https?:\/\/(?:[^/@?#]*@)?([^/:?#\[\]]+)(?::\d+)?(?:[/?#]|$)/i.exec(p.url);
    if (m && !/^[\d.]+$/.test(m[1])) policy[m[1].toLowerCase().replace(/\.$/, "")] = [bootstrap];
  }
  // Mihomo 会拆开逗号组合。`+.域名` 还会写入根域，冲突时仅保留它的子域。
  const hosts = new Set(Object.keys(policy));
  for (const key of Object.keys(prior || {})) {
    if (/^geosite:/i.test(key)) {
      const sites = key.slice(8).split(",").map(s => s.trim()).filter(s => s.toLowerCase() !== "cn");
      const name = "geosite:" + sites.join(",");
      // geosite 按顺序匹配，同一项只保留首先命中的上游。
      if (sites.length && !(name in policy)) policy[name] = prior[key];
    } else if (/^rule-set:/i.test(key)) {
      policy[key] = prior[key];
    } else {
      const domains = [];
      for (const part of key.split(",")) {
        const domain = part.trim();
        const lower = domain.toLowerCase();
        if (!domain || hosts.has(lower)) continue;
        domains.push(lower.startsWith("+.") && hosts.has(lower.slice(2)) ? domain.slice(1) : domain);
      }
      if (domains.length) policy[domains.join(",")] = prior[key];
    }
  }
  policy["geosite:cn"] = [bootstrap];
  return policy;
}

function main(config) {
  const nodes = config.proxies || [];
  const groups = config["proxy-groups"] || [];
  const providers = config["proxy-providers"] || {};
  const providerNames = Object.keys(providers);
  const priorDNS = config.dns || {};
  // 旧版没有标记，须同时找到它创建的直连节点、DNS 组和两条上游。
  const legacyDirect = nodes.find(p => p.name === "国内IPv6优先" && p.type === "direct" &&
    p["ip-version"] === "ipv6-prefer" && p.udp === true && Object.keys(p).length === 4);
  const previous = groups.find(g => g[ownerKey] === "dns") || (legacyDirect && groups.find(g =>
    /^DNS-Proxy(?:-\d+)?$/.test(g.name) && g.type === "select" && g["empty-fallback"] === "REJECT" &&
    g["exclude-type"] === "Direct|Compatible|Pass|Dns|Reject|RejectDrop" &&
    Object.keys(g).every(k => ["name", "type", "empty-fallback", "exclude-type", "proxies", "use"].includes(k)) &&
    publicDoh.every(url => (priorDNS.nameserver || []).includes(url + "#" + g.name))));
  const oldDirect = nodes.find(p => p[ownerKey] === "direct") || (previous && !previous[ownerKey] && legacyDirect);
  const sourceNodes = nodes.filter(p => p !== oldDirect);
  const sourceGroups = groups.filter(g => g !== previous);
  const occupied = new Set(sourceNodes.concat(sourceGroups).map(p => p.name).concat(providerNames));
  const directName = oldDirect && !occupied.has(oldDirect.name) ? oldDirect.name : freeName("国内IPv6优先", occupied);
  const alias = previous && !occupied.has(previous.name) ? previous.name : freeName("DNS-Proxy", occupied);
  const remoteNames = new Set(sourceNodes.filter(p => p.name && p.type && !localTypes.test(p.type)).map(p => p.name));
  const byName = new Map(sourceGroups.map(g => [g.name, g]));
  const onlyRemote = staticGroupMatcher(byName, remoteNames);
  const preferred = sourceGroups.find(g => g.type === "select" && onlyRemote(g.name));
  const dnsGroup = { name: alias, type: "select", "empty-fallback": "REJECT", "exclude-type": excludedTypes };
  dnsGroup[ownerKey] = "dns";
  const hasRemote = remoteNames.size > 0 || providerNames.length > 0;
  if (preferred) {
    dnsGroup.proxies = [preferred.name];
  } else {
    if (remoteNames.size) dnsGroup.proxies = Array.from(remoteNames);
    if (providerNames.length) dnsGroup.use = providerNames;
    if (!hasRemote) dnsGroup.proxies = ["REJECT"];
  }

  const direct = { name: directName, type: "direct", "ip-version": "ipv6-prefer" };
  direct[ownerKey] = "direct";
  config.proxies = sourceNodes.concat([direct]);
  // include-all 会把新增的直连也纳入自动选择；仅排除这个生成的名字。
  const exclusion = "^" + directName + "$";
  const oldExclusion = oldDirect && oldDirect.name !== directName ? "^" + oldDirect.name + "$" : null;
  config["proxy-groups"] = sourceGroups.map(g => {
    if (!g["include-all"] && !g["include-all-proxies"]) return g;
    const filters = g["exclude-filter"] ? g["exclude-filter"].split("`").filter(s => s !== oldExclusion) : [];
    if (!filters.includes(exclusion)) filters.push(exclusion);
    return Object.assign({}, g, { "exclude-filter": filters.join("`") });
  }).concat([dnsGroup]);

  byName.set(alias, dnsGroup);
  config.rules = applyRouting(config, directName, oldDirect && oldDirect.name, byName);
  // 纯直连订阅沿用国内 DoH。有 provider 就等待远端节点，空组期间拒绝代理 DNS。
  const upstream = hasRemote ? publicDoh.map(url => url + "#" + alias) : [bootstrap];
  config.ipv6 = true;
  config.dns = Object.assign({ listen: "127.0.0.1:1053" }, priorDNS, {
    enable: true, ipv6: true, "enhanced-mode": "fake-ip", "respect-rules": false,
    "fake-ip-range": priorDNS["fake-ip-range"] || "198.18.0.1/16",
    "fake-ip-range6": priorDNS["fake-ip-range6"] || "2001:2::0/64",
    "default-nameserver": [bootstrap], "proxy-server-nameserver": [bootstrap],
    nameserver: upstream, "direct-nameserver": upstream.slice(), "direct-nameserver-follow-policy": true,
    "nameserver-policy": dnsPolicy(priorDNS["nameserver-policy"], providers), fallback: []
  });
  const tun = config.tun || {};
  config.tun = Object.assign({}, tun, {
    "auto-route": true, "strict-route": true,
    "dns-hijack": Array.from(new Set([].concat(tun["dns-hijack"] || [], "any:53", "tcp://any:53")))
  });
  return config;
}
