# free-sub-hub

零成本个人免费代理订阅系统：定时从多个公开免费节点源采集、合并去重、用 mihomo 内核真实测速，只保留可用节点，发布为 Clash / V2Ray / sing-box 三种订阅格式，托管在 GitHub Pages。

## 订阅地址

- Clash / Mihomo: https://a2315758011.github.io/free-sub-hub/clash.yaml
- V2Ray (base64): https://a2315758011.github.io/free-sub-hub/v2ray.txt
- sing-box: https://a2315758011.github.io/free-sub-hub/sing-box.json
- 状态页: https://a2315758011.github.io/free-sub-hub/

## 工作原理

1. 每 3 小时 GitHub Actions 自动运行 `scripts/pipeline.py`
2. 采集 6 个公开免费节点源（mahdibland/V2RayAggregator、ermaozi/get_subscribe、ripaojiedian/freenode、peasoft/NoMoreWalls）
3. 解析 vmess / vless / trojan / ss / hysteria2 分享链接及 Clash YAML
4. 合并去重后，用 mihomo 内核逐个测真实代理延迟（访问 gstatic 204）
5. 存活节点按延迟排序，生成订阅发布到 gh-pages 分支
6. 无存活节点时不发布，保留上次有效订阅

## 来源台账

所有已提取、已测试过的订阅来源记录在 [sources.json](sources.json)。新增来源前先查重，避免重复提取、重复测试；每轮提取测试后把结果补记进去。

## 使用

在 Clash / Mihomo / Stash 等客户端中导入上面的 Clash 订阅链接即可；V2RayN / V2RayNG 用 v2ray.txt；sing-box 客户端用 sing-box.json。

## 致谢

- [mihomo (Clash.Meta)](https://github.com/MetaCubeX/mihomo)
- [mahdibland/V2RayAggregator](https://github.com/mahdibland/V2RayAggregator)
- [ermaozi/get_subscribe](https://github.com/ermaozi/get_subscribe)
- [ripaojiedian/freenode](https://github.com/ripaojiedian/freenode)
- [peasoft/NoMoreWalls](https://github.com/peasoft/NoMoreWalls)
