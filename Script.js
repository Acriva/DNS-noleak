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

function applyRouting(input, directName, oldDirectName, isReject) {
  const rules = input.slice();
  let end = input.length;
  let hasPrivate = false;
  let hasChina = false;
  for (let i = 0; i < input.length; i++) {
    const fields = input[i].split(",").map(s => s.trim());
    const type = fields[0].toUpperCase();
    if (type === "MATCH") {
      // 白名单订阅只放行已有规则明确允许的流量。
      if (isReject(fields[1])) return rules;
      if (fields[1] === "PASS" || fields[1] === "PASS-RULE") continue;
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
  return rules.slice(0, end).concat(fallback, rules.slice(end));
}

function dnsPolicy(prior, providers) {
  const policy = Object.create(null);
  // Boa 提供 ECMAScript 环境。这里只需要 URL 的主机名，跳过 IP 字面量。
  for (const p of Object.values(providers)) {
    if (p.type !== "http" || !p.url) continue;
    const m = /^https?:\/\/(?:[^/@?#]*@)?([^/:?#\[\]]+)(?::\d+)?(?:[/?#]|$)/i.exec(p.url);
    if (m && !/^[\d.]+$/.test(m[1])) policy[m[1].toLowerCase().replace(/\.$/, "")] = [bootstrap];
  }
  // 节点集合的下载域名优先，其次是订阅的内网、VPN 等例外，最后是国内默认项。
  for (const key of Object.keys(prior || {})) {
    const lower = key.toLowerCase();
    if (!(lower in policy) && lower !== "geosite:cn") policy[key] = prior[key];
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
  config["proxy-groups"] = sourceGroups.map(g => {
    if (!g["include-all"] && !g["include-all-proxies"]) return g;
    const filters = g["exclude-filter"] ? g["exclude-filter"].split("`") : [];
    if (filters.includes(exclusion)) return g;
    return Object.assign({}, g, { "exclude-filter": filters.concat(exclusion).join("`") });
  }).concat([dnsGroup]);

  const rejects = new Set(["REJECT", "REJECT-DROP"]);
  sourceNodes.filter(p => /^reject(?:-drop)?$/i.test(p.type)).forEach(p => rejects.add(p.name));
  config.rules = applyRouting(config.rules || [], directName, oldDirect && oldDirect.name, staticGroupMatcher(byName, rejects));
  // 纯直连订阅沿用国内 DoH。有 provider 就等待远端节点，空组期间拒绝代理 DNS。
  const upstream = hasRemote ? publicDoh.map(url => url + "#" + alias) : [bootstrap];
  config.ipv6 = true;
  config.dns = Object.assign({ listen: "127.0.0.1:1053" }, priorDNS, {
    enable: true, ipv6: true, "enhanced-mode": "fake-ip", "respect-rules": false,
    "default-nameserver": [bootstrap], "proxy-server-nameserver": [bootstrap],
    nameserver: upstream, "direct-nameserver": upstream.slice(), "direct-nameserver-follow-policy": true,
    "nameserver-policy": dnsPolicy(priorDNS["nameserver-policy"], providers), fallback: []
  });
  const tun = config.tun || {};
  config.tun = Object.assign({}, tun, {
    "auto-route": true, "strict-route": true,
    "dns-hijack": Array.from(new Set((tun["dns-hijack"] || []).concat(["any:53", "tcp://any:53"])))
  });
  return config;
}
