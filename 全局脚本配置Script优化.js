function main(config) {
  const USER_CONFIG = {
    // 1. 节点黑名单：包含这些关键词的节点将被自动删除（小写匹配）
    excludeKeywords: ["剩余流量", "套餐到期", "客户端设置", "测试", "电报群", "防失联页", "废弃", "官网"],
    
    // 2. 节点白名单：如果留空 []，则保留所有（除黑名单外）；
    //    如果填入 ["香港", "新加坡", "日本"]，则只保留包含这些词的节点。
    includeKeywords: [],
    
    // 3. 强制直连的国内大厂域名（避免走代理浪费流量）
    //    （RULE-SET direct 已包含绝大多数，这里仅作为“额外补充”）
    directDomains: [
      "baidu.com", "taobao.com", "jd.com", "douyin.com", "zhihu.com",
      "bilibili.com", "qq.com", "tencent.com", "weibo.com", "163.com",
      "csdn.net", "aliyun.com", "bing.com", "docker.1ms.run", "docker.xuanyuan.me"
    ]
  };
  
  // 定义垃圾关键词（中英双语 + 特殊符号），proxy-group中的proxies中包含这些关键词的节点将被自动删除
  var GARBAGE_KEYWORDS = [
    // 中文
    "剩余流量", "套餐到期", "用不了", "重新导入", 
    "手机流量", "客户端", "过期", "试用", "官网",
    "流量已用", "无法连接", "测试节点", "电报群",
    "防失联",
    // 英文（国际机场常见）
    "Expired", "Traffic", "Banned", "Deprecated", 
    "Test", "Trial", "Official", "Website",
    // 特殊标点（单独的 . 或 - 开头的注释）
    "。", "：", "（", "）"
  ];
  // ============================================================
  // 定义外部规则集（Rule-Providers）- 动态更新，减少本地维护量
  // ============================================================
  if (!config["rule-providers"]) {
    config["rule-providers"] = {};
  }
  // 仅在用户未定义时才添加，防止覆盖用户自建的规则集地址
  if (!config["rule-providers"]["reject"]) {
    config["rule-providers"]["reject"] = {
      type: 'http',
      behavior: 'domain',
      url: 'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/reject.txt',
      path: './ruleset/reject.yaml',
      interval: 86400  // 24小时更新一次
    };
  }
  if (!config["rule-providers"]["private"]) {
    config["rule-providers"]["private"] = {
      type: 'http',
      behavior: 'domain',
      url: 'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/private.txt',
      path: './ruleset/private.yaml',
      interval: 86400
    };
  }
  if (!config["rule-providers"]["direct"]) {
    config["rule-providers"]["direct"] = {
      type: 'http',
      behavior: 'domain',
      url: 'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt',
      path: './ruleset/direct.yaml',
      interval: 86400
    };
  }
  if (!config["rule-providers"]["gfw"]) {
    config["rule-providers"]["gfw"] = {
      type: 'http',
      behavior: 'domain',
      url: 'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/gfw.txt',
      path: './ruleset/gfw.yaml',
      interval: 86400
    };
  }
  if (!config["rule-providers"]["telegramcidr"]) {
    config["rule-providers"]["telegramcidr"] = {
      type: 'http',
      behavior: 'ipcidr',   // IP 段类型，无需 DNS 解析
      url: 'https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/telegramcidr.txt',
      path: './ruleset/telegramcidr.yaml',
      interval: 86400
    };
  }
  // ============================================================
  // 剔除无用节点（黑名单 + 白名单双重过滤）
  // ============================================================
  if (config.proxies && Array.isArray(config.proxies)) {
    var filteredProxies = [];
    for (var i = 0; i < config.proxies.length; i++) {
      var node = config.proxies[i];
      var name = node.name || "";
      var shouldKeep = true;

      // 1 黑名单过滤（包含关键词则丢弃）
      for (var j = 0; j < USER_CONFIG.excludeKeywords.length; j++) {
        if (name.toLowerCase().indexOf(USER_CONFIG.excludeKeywords[j].toLowerCase()) !== -1) {
          shouldKeep = false;
          break;
        }
      }
      if (!shouldKeep) continue;

      // 2 白名单过滤（如果用户填了白名单，则只保留匹配的）
      if (USER_CONFIG.includeKeywords.length > 0) {
        var matchedWhite = false;
        for (var k = 0; k < USER_CONFIG.includeKeywords.length; k++) {
          if (name.toLowerCase().indexOf(USER_CONFIG.includeKeywords[k].toLowerCase()) !== -1) {
            matchedWhite = true;
            break;
          }
        }
        if (!matchedWhite) shouldKeep = false;
      }

      if (shouldKeep) {
        filteredProxies.push(node);
      }
    }
    config.proxies = filteredProxies;
  }

  // ============================================================
  // 智能查找默认代理组，智能识别 - 覆盖所有边缘情况
  // ============================================================
  

  // 6.1 ★ 第一步：深度清洗所有 proxy-groups 里的 proxies 列表
  if (config["proxy-groups"] && Array.isArray(config["proxy-groups"])) {
    for (var g = 0; g < config["proxy-groups"].length; g++) {
      var group = config["proxy-groups"][g];
      if (group.proxies && Array.isArray(group.proxies)) {
        var cleanedProxies = [];
        for (var p = 0; p < group.proxies.length; p++) {
          var item = group.proxies[p];
          // 如果是非字符串（如对象节点），直接保留
          if (typeof item !== "string") {
            cleanedProxies.push(item);
            continue;
          }
          // 检查是否包含垃圾关键词（忽略大小写）
          var isGarbage = false;
          var lowerItem = item.toLowerCase();
          for (var k = 0; k < GARBAGE_KEYWORDS.length; k++) {
            if (lowerItem.indexOf(GARBAGE_KEYWORDS[k].toLowerCase()) !== -1) {
              isGarbage = true;
              break;
            }
          }
          if (!isGarbage) {
            cleanedProxies.push(item);
          }
        }
        group.proxies = cleanedProxies;
      }
    }
  }

  // 6.2 ★ 第二步：智能识别/创建父级组
  var proxyGroup = null;

  if (config["proxy-groups"] && Array.isArray(config["proxy-groups"])) {
    var totalGroups = config["proxy-groups"].length;

    // ---------- 场景 1：如果只有一个组，直接用这个组 ----------
    if (totalGroups === 1) {
      proxyGroup = config["proxy-groups"][0].name;
    } 
    else {
      // ---------- 场景 2：有多个组，先尝试查找现有父类 ----------
      // 收集所有组名（用于判断血缘关系）
      var allGroupNames = [];
      for (var i = 0; i < config["proxy-groups"].length; i++) {
        allGroupNames.push(config["proxy-groups"][i].name);
      }

      var foundParent = null;

      // 遍历查找：type 为 select，且 proxies 中引用了其他组
      for (var j = 0; j < config["proxy-groups"].length; j++) {
        var group = config["proxy-groups"][j];
        if (group.type !== "select") continue;
        
        if (group.proxies && Array.isArray(group.proxies)) {
          for (var q = 0; q < group.proxies.length; q++) {
            var subItem = group.proxies[q];
            // 如果子项名字存在于所有组名列表中，说明引用了其他组 => 是父类
            if (allGroupNames.indexOf(subItem) !== -1) {
              foundParent = group.name;
              break;
            }
          }
        }
        if (foundParent) break;
      }

      if (foundParent) {
        // ✅ 情况 A：存在现有父类，直接使用（完美）
        proxyGroup = foundParent;
      } 
      else {
        // ❌ 情况 B：没有现有父类（全是平级组）

        // 只要存在至少一个 type: select 的组，且组数 >= 2，就自动新建父类，把所有组装进去，确保面板切换完全自由。
        var hasSelectGroup = false;
        for (var s = 0; s < config["proxy-groups"].length; s++) {
          if (config["proxy-groups"][s].type === "select") {
            hasSelectGroup = true;
            break;
          }
        }

        if (hasSelectGroup && totalGroups >= 2) {
          // ★ 自动创建父级总开关（聚合所有组）
          var childNames = [];
          for (var c = 0; c < config["proxy-groups"].length; c++) {
            childNames.push(config["proxy-groups"][c].name);
          }
          
          var newMaster = {
            name: "🎯 总开关（自动生成）",
            type: "select",
            proxies: childNames
          };
          
          // 插入到数组最前面（面板置顶）
          config["proxy-groups"].unshift(newMaster);
          proxyGroup = "🎯 总开关（自动生成）";
        } 
        else {
          // 情况 C：没有 select 组（只有 url-test / fallback），
          //        直接挑选一个 url-test 或 fallback 作为出口。
          var fallbackGroup = null;
          for (var m = 0; m < config["proxy-groups"].length; m++) {
            if (config["proxy-groups"][m].type === "url-test") {
              fallbackGroup = config["proxy-groups"][m].name;
              break;
            }
          }
          if (!fallbackGroup) {
            for (var n = 0; n < config["proxy-groups"].length; n++) {
              if (config["proxy-groups"][n].type === "fallback") {
                fallbackGroup = config["proxy-groups"][n].name;
                break;
              }
            }
          }
          if (!fallbackGroup && config["proxy-groups"].length > 0) {
            fallbackGroup = config["proxy-groups"][0].name;
          }
          proxyGroup = fallbackGroup;
        }
      }
    }
  }

  // 6.3 ★ 终极兜底（防一切意外）
  if (!proxyGroup) {
    proxyGroup = "PROXY";
  }

  // ============================================================
  // 构建自定义规则（前置插入，永远不被订阅覆盖）
  // 【规则顺序解释（从上到下优先级递减）】
  // 1. 私有/保留 IP 直连
  // 2. 广告/恶意域名 REJECT（丢弃）
  // 3. 国内大厂域名直连（硬编码 + RULE-SET direct）
  // 4. 国外核心服务走代理（硬编码防呆）
  // 5. GFW 列表走代理（RULE-SET gfw）
  // 6. Telegram IP 段走代理
  // 7. 中国 IP 直连（GEOIP,CN）—— 核心！国内流量零代理
  // 8. 公共 DNS IP 直连（防污染）
  // 9. 订阅原始规则（兜底）
  // ============================================================
  var myRules = [];

  // 1 【最高优先级】私有 IP + 保留地址 -> 直连（不经过任何代理）
  myRules.push("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
  myRules.push("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve");
  myRules.push("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve");
  myRules.push("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve");
  myRules.push("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve");
  myRules.push("IP-CIDR,0.0.0.0/8,DIRECT,no-resolve");
  myRules.push("IP-CIDR,224.0.0.0/4,DIRECT,no-resolve");
  myRules.push("IP-CIDR,240.0.0.0/4,DIRECT,no-resolve");

  // 2 广告/恶意域名 -> 直接 REJECT（节省流量，提升隐私）
  myRules.push("RULE-SET,reject,REJECT");

  // 3 内网/私有域名 -> 直连（如 router.asus.com）
  myRules.push("RULE-SET,private,DIRECT");

  // 4 用户指定的国内大厂域名直连（个性化补充）
  for (var d = 0; d < USER_CONFIG.directDomains.length; d++) {
    myRules.push("DOMAIN-SUFFIX," + USER_CONFIG.directDomains[d] + ",DIRECT");
  }

  // 5 社区维护的国内直连大厂域名集 -> 直连（覆盖绝大多数国内网站）
  myRules.push("RULE-SET,direct,DIRECT");

  // 6 硬编码境外核心服务 -> 走代理（防呆设计，即使 GFW 规则集加载失败也能保证访问）
  var proxyDomains = [
    "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "ai.com",
    "anthropic.com", "claude.ai",
    "google.com", "gstatic.com", "googleapis.com", "youtube.com", "ytimg.com",
    "github.com", "githubusercontent.com", "githubassets.com",
    "t.me", "telegram.org"
  ];
  for (var p = 0; p < proxyDomains.length; p++) {
    myRules.push("DOMAIN-SUFFIX," + proxyDomains[p] + "," + proxyGroup);
  }

  // 7 社区维护的 GFW 列表 -> 走代理（包含 twitter/facebook/spotify 等）
  // ★★★ 必须放在 GEOIP,CN 前面！防止被污染的中国 CDN IP 导致直连失败 ★★★
  myRules.push("RULE-SET,gfw," + proxyGroup);

  // 8 Telegram IP 段 -> 走代理（避免域名规则漏掉 IP 直连的情况）
  myRules.push("RULE-SET,telegramcidr," + proxyGroup + ",no-resolve");

  // 9 ★ 核心回国规则：中国 IP -> 直连（确保 99% 国内流量绝不走 VPN）
  myRules.push("GEOIP,CN,DIRECT");

  // 10 公共 DNS 服务器 IP -> 直连（防止 DNS 查询流量误走代理导致解析延迟）
  myRules.push("IP-CIDR,1.1.1.1/32,DIRECT,no-resolve");
  myRules.push("IP-CIDR,8.8.8.8/32,DIRECT,no-resolve");
  myRules.push("IP-CIDR,8.8.4.4/32,DIRECT,no-resolve");

  // 11 将这里的规则与订阅规则合并（这里的规则永远在最前面，永不覆盖）
   var finalRules = [];
  // 先加入我的自定义规则
  finalRules = finalRules.concat(myRules);
  // 再加入订阅原有规则
  if (config.rules && Array.isArray(config.rules)) {
    finalRules = finalRules.concat(config.rules);
  }
  // 所有未匹配流量走直连（满足“非必要不VPN”）
  
  let index = finalRules.findIndex(
    r => r.startsWith("MATCH,")
  );


  if (index !== -1) {
    finalRules[index] = "MATCH,DIRECT";
  } else {
    finalRules.push("MATCH,DIRECT");
  }
  
  
  // 写回配置
  config.rules = finalRules;
  
  // 返回最终配置
  return config;
}
