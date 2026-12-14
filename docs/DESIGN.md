# breakout — 设计说明

## 判定边界

- Zone is an explicit field, not inferred from the action name — an action is only evidence of escape when its target zone is host.
- Privilege-then-execute is a two-step state machine: a single sudo or a single exec is not an escape.
- Domain matching strips scheme, port and trailing dot so an allowlist entry is not defeated by formatting.

## 证据模型

每条 Finding 固定字段：source、line、rule、title、severity、why、evidence。
evidence 是原始输入行的截断副本（≤200 字符），保证结论可回到输入复核。

## 一致性契约

render_text 与 render_json 只消费同一个 Report 对象；规则选择、排序、严重度过滤
全部在 audit 阶段完成。格式化函数禁止二次筛选。

## 静默可见

零 finding 时必须写一条 note。输入解析失败写 errors。
