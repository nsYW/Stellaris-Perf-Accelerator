- 修复 ASLR 环境下词法/内存写入/虚表去虚化钩子偏移偏差，以及限时宣战理由 `destroy_if` 极性、星球作用域解析与延迟修正引用守卫等边界问题
- 修复异步存档落盘双写与屏障计数下溢问题，完成全量引擎与薄层稳定性加固
- 全量契约校验 `357/357` 零休眠，实机存档守恒验证通过

- Fixed live-ASLR offsets for lexer/memory-write/devirtualizer hooks, timed CB `destroy_if` polarity, planet scope resolution, and deferred modifier guards
- Fixed async save spool double-write and barrier counter underflow, plus full engine and thin-layer stability hardening
- Verified `357/357` contracts (`0` slept) and OFF/ON save conservation
