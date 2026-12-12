const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

// 模拟客户端的全局 main(config) 入口和 JSON 边界，不读取用户订阅。
const script = fs.readFileSync(path.join(__dirname, "../Script.js"), "utf8");
const main = vm.runInNewContext(script + "\nmain");
function run(config) {
  return JSON.parse(JSON.stringify(main(structuredClone(config))));
}

const direct = "国内IPv6优先";
const bootstrap = ["https://223.5.5.5/dns-query"];
const proxy = { name: "node", type: "socks5", server: "127.0.0.1", port: 1080 };
const select = (name, proxies) => ({ name, type: "select", proxies });
const dnsGroup = c => c["proxy-groups"].find(g => g["x-verge-cn-ipv6"] === "dns");

test("只改国内目的地的 DIRECT，保留源地址、逻辑规则和同名小写组", () => {
  const keep = [
    "SRC-GEOIP,CN,DIRECT", "GEOIP,CN,DIRECT,src", "GEOIP,CN,direct",
    "AND,((NETWORK,TCP),(GEOIP,CN)),DIRECT", "GEOSITE,cn,REJECT"
  ];
  const c = run({ rules: [...keep, "GEOIP,CN,DIRECT,no-resolve", "MATCH,DIRECT"] });
  assert.deepEqual(c.rules, [...keep, "GEOIP,CN," + direct + ",no-resolve",
    "GEOSITE,private,DIRECT", "MATCH,DIRECT"]);
});

test("保留拒绝出口、嵌套混合组以及过滤后可能回退到 REJECT 的组", () => {
  const groups = [
    select("mixed", ["DIRECT", "deny"]), select("outer", ["mixed"]),
    { ...select("filtered", ["DIRECT"]), "exclude-filter": ".*", "empty-fallback": "REJECT" },
    { name: "all", type: "select", "include-all-proxies": true }
  ];
  for (const name of ["REJECT", "REJECT-DROP", "deny", "outer", "filtered", "all"]) {
    const rules = ["DOMAIN,allow.example,DIRECT", "MATCH," + name];
    const c = run({ proxies: [{ name: "deny", type: "reject" }], "proxy-groups": groups, rules });
    assert.deepEqual(c.rules, rules, name);
  }
});

test("内联 provider 的拒绝节点同样保护 MATCH，未引用的集合不影响分流", () => {
  const providers = {
    blocked: { type: "inline", payload: [{ name: "stop", type: "reject" }] },
    normal: { type: "inline", payload: [proxy] }
  };
  function rulesFor(options) {
    return run({ "proxy-providers": providers, "proxy-groups": [{ name: "end", type: "select", ...options }],
      rules: ["MATCH,end"] }).rules;
  }
  for (const options of [{ use: ["blocked"] }, { "include-all-providers": true }, { "include-all": true }]) {
    assert.deepEqual(rulesFor(options), ["MATCH,end"]);
  }
  assert.deepEqual(rulesFor({ use: ["normal"] }), ["GEOSITE,private,DIRECT", "GEOSITE,cn," + direct, "MATCH,end"]);
});

test("可跳过的 MATCH 后若仍有规则，不能把直连插到它们前面", () => {
  const groups = [select("maybe", ["node", "PASS"])];
  for (const rules of [
    ["MATCH,maybe", "MATCH,REJECT"], ["MATCH,node", "NETWORK,UDP,REJECT"],
    ["MATCH,PASS", "MATCH,REJECT-DROP"]
  ]) {
    assert.deepEqual(run({ proxies: [proxy], "proxy-groups": groups, rules }).rules, rules);
  }
});

test("普通分流仍补齐缺失项，保留用户规则的优先级", () => {
  const c = run({ proxies: [proxy], "proxy-groups": [select("out", ["DIRECT", "node"])],
    rules: ["GEOSITE,private,REJECT", "MATCH,PASS", "MATCH,out"] });
  assert.deepEqual(c.rules, ["GEOSITE,private,REJECT", "MATCH,PASS", "GEOSITE,cn," + direct, "MATCH,out"]);
  assert.deepEqual(dnsGroup(c).proxies, ["node"]);
});

test("DNS 优先跟随纯代理组，合并重名时不动用户节点和原有过滤器", () => {
  const c = run({
    proxies: [proxy, { name: direct, type: "direct" }],
    "proxy-groups": [select("DNS-Proxy", ["DIRECT"]), select("exit", ["node"]),
      { name: "all", type: "select", "include-all": true, "exclude-filter": "slow" }]
  });
  assert.deepEqual(dnsGroup(c).proxies, ["exit"]);
  assert.equal(dnsGroup(c).name, "DNS-Proxy-2");
  assert.equal(c["proxy-groups"][2]["exclude-filter"], "slow`^" + direct + "-2$");
  assert.deepEqual(c.dns.nameserver, ["https://8.8.8.8/dns-query#DNS-Proxy-2", "https://1.1.1.1/dns-query#DNS-Proxy-2"]);
  assert.deepEqual(c.dns["direct-nameserver"], c.dns.nameserver);
  assert.deepEqual(run(c), c);
});

test("纯直连与暂时空的 provider 使用不同上游", () => {
  const plain = run({});
  assert.deepEqual(plain.dns.nameserver, bootstrap);
  assert.deepEqual(run(plain), plain);
  const c = run({ "proxy-providers": { pool: { type: "file", path: "./pool.yaml" } } });
  assert.deepEqual(dnsGroup(c).use, ["pool"]);
  assert.equal(dnsGroup(c)["empty-fallback"], "REJECT");
  assert.ok(dnsGroup(c)["exclude-type"].split("|").includes("Direct"));
  assert.ok(c.dns.nameserver.every(url => url.endsWith("#DNS-Proxy")));
  assert.deepEqual(c.dns.fallback, []);
});

test("订阅更新引入重名节点后，旧的自动排除项不会误删新节点", () => {
  const original = run({ "proxy-groups": [
    { name: "all", type: "select", "include-all-proxies": true, "exclude-filter": "slow" }
  ] });
  original.proxies.push({ ...proxy, name: direct });
  const updated = run(original);
  assert.equal(updated["proxy-groups"][0]["exclude-filter"], "slow`^" + direct + "-2$");
  assert.deepEqual(updated.rules, ["GEOSITE,private,DIRECT", "GEOSITE,cn," + direct + "-2"]);
  assert.deepEqual(dnsGroup(updated).proxies, [direct]);
  assert.deepEqual(run(updated), updated);
});

test("拆分冲突策略，保留子域、内网和规则集，跳过 IP 地址", () => {
  const c = run({
    "proxy-providers": {
      pool: { type: "http", url: "https://Sub.Example.:8443/feed" },
      v4: { type: "http", url: "https://192.0.2.1/feed" },
      v6: { type: "http", url: "https://[2001:db8::1]/feed" }
    },
    dns: { "nameserver-policy": {
      "SUB.example,corp.lan": "10.0.0.1", "+.Sub.Example": "10.0.0.2",
      "geosite:CN,private": "10.0.0.3", "rule-set:Work,VPN": "10.0.0.4"
    } }
  });
  const policy = c.dns["nameserver-policy"];
  assert.deepEqual(policy, {
    "sub.example": bootstrap, "corp.lan": "10.0.0.1", ".Sub.Example": "10.0.0.2",
    "geosite:private": "10.0.0.3", "rule-set:Work,VPN": "10.0.0.4", "geosite:cn": bootstrap
  });
  assert.equal(Object.keys(policy).at(-1), "geosite:cn");
  assert.deepEqual(run(c), c);
});

test("切换为 fake-ip 时补全地址池，自定义网段保持不变", () => {
  const c = run({ dns: { "enhanced-mode": "redir-host", "fake-ip-range": "" } });
  assert.equal(c.dns["fake-ip-range"], "198.18.0.1/16");
  assert.equal(c.dns["fake-ip-range6"], "2001:2::0/64");
  const custom = { "fake-ip-range": "198.19.0.1/16", "fake-ip-range6": "fd00:1234::/64" };
  const output = run({ dns: custom });
  for (const [key, value] of Object.entries(custom)) assert.equal(output.dns[key], value);
});

test("TUN 保留开关，兼容单条 DNS 劫持配置并去重", () => {
  const c = run({ tun: { enable: false, "dns-hijack": "any:53" } });
  assert.equal(c.tun.enable, false);
  assert.deepEqual(c.tun["dns-hijack"], ["any:53", "tcp://any:53"]);
  assert.deepEqual(run(c), c);
});
