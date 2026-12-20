- 修复联机开局失步与并发缓存隐患：移除超空间寻路壁钟超时、收紧只读并行上下文与敌对缓存 epoch、补齐 `CModifier` 写入代际与 J-ZMC Dekker 同步、修复 `%lli` 八进制定点解析及 Day-0 切局重置
- 修复 `fromfrom` 自环作用域链解析导致的游牧契约受限及传奇领袖凯德斯探索任务后续消失问题，加固传感器阻挡 Mod 兼容缓存
- 契约校验 `357/357` 零休眠，实机存档守恒验证通过

- Fixed multiplayer early-game desync & cache races: removed hyperlane wall-clock TTL, tightened read-only parallel context and hostile cache epochs, added `CModifier` write gen bumps & J-ZMC Dekker handshake, fixed `%lli` octal fixed-point parsing and Day-0 session reset
- Fixed `fromfrom` self-loop scope resolution breaking Nomad contracts and Keides legendary paragon exploration quest progression, plus mod-sound sensor-blocking cache
- Verified `357/357` contracts (`0` slept) and live save conservation
