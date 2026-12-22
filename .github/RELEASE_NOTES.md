- 修复了误将引擎默认置 1 的只读守卫标志当作并行 AI 标志，导致新局星系生成期间科技潜能等只读缓存冻结脏结果、游牧+生物舰开局无玩家国家与首都方舟的问题（#8）
- 修复了并行 barrier 结束时 `g_opinion_epoch` 推进被同一标志误阻断的问题，补充离线回归单测

- Fixed false-positive read-only ParFor detection during galaxy generation caused by reading Stellaris's default-1 internal readonly guard byte, which froze stale tech-potential caches and broke Nomad + bioship new-game country/arkship initialization (#8)
- Fixed `g_opinion_epoch` advancement on ParFor barrier completion and added offline regression tests
