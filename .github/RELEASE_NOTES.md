- 修复了 `event_scope_getowner` 跳表解码遗漏星界裂隙作用域导致的星界裂隙探索不弹决策窗并自动随机选选项的问题（同时新增跳表目标后置防呆守卫）
- 新增了存档/词法二进制写入 Token 全量动态提取与体哈希自动休眠契约增强（`357/357` 0 休眠），以及 `stellaris_overrides.json` 紧急熔断支持，进一步提升未来游戏更新后的防崩兼容性

- Fixed Astral Rift exploration skipping decision windows and auto-selecting random options caused by a missing AstralRift scope bit decode case in `event_scope_getowner` (with a new fail-closed target guard)
- Added full dynamic extraction for binary writer token IDs, strengthened body-contract auto-sleep coverage (`357/357` verified, `0` slept), and added `stellaris_overrides.json` Day-0 kill-switch support for stronger cross-patch resilience
