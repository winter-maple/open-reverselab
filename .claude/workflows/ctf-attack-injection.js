export const meta = {
  name: 'ctf-attack-injection',
  description: 'Injection worker: SQLi/NoSQLi/SSTI/GraphQL/HPP/CRLF/prototype pollution/gRPC',
  phases: [
    { title: 'KB 路由' },
    { title: '注入面验证' },
    { title: '证据写回' },
  ],
}

const target = typeof args === 'string' ? args : args?.target || ''
if (!target) throw new Error('ctf-attack-injection requires args.target or string target')
const caseName = typeof args === 'object' && args?.caseName ? args.caseName : ''
const manifest = typeof args === 'object' && args?.manifest ? args.manifest : ''
if (!caseName || !manifest) throw new Error('ctf-attack-injection requires args.caseName and args.manifest')
const reportRoot = typeof args === 'object' && args?.reportRoot ? args.reportRoot : 'reports/ctf-website'
const innerIterations = typeof args === 'object' && args?.innerIterations ? Number(args.innerIterations) : 0
const focus = typeof args === 'object' && args?.focus ? args.focus : []
const execute = args?.execute !== false

phase('KB 路由')
const kb = await agent(
  `为 injection 攻击读取 KB。必须运行：
\`\`\`bash
PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)
"$PY" scripts/ctf-website/kb_router.py "sqli nosqli ssti graphql hpp crlf prototype pollution grpc"
\`\`\`
读取 03-injection 与 24-database 相关文件。`,
  { label: 'injection-kb', phase: 'KB 路由' },
)

phase('注入面验证')
const result = await agent(
  execute
    ? `对 ${target} 做一轮注入 worker。

Manifest: ${manifest}
Execute: ${execute}
Inner iterations: ${innerIterations || 'until convergence/status change'}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends；先读再测，不要重复已证伪或已覆盖的测试）:
${JSON.stringify(focus, null, 2)}

0. 内部循环协议：plan → execute payload/request → observe response/evidence → mutate payload/encoding/context → retry。不要只试一次；未设置 innerIterations 时迭代到证据确认、路径证伪或状态变化。
1. 每个 hypothesis 都要关联 endpoint/parameter、触发依据、测试动作、预期信号和停止条件；先读取上方历史 focus/dead ends，避免重做相同测试。
2. 参数/表单/API/GraphQL endpoint 枚举。
3. SQLi/NoSQLi：error/boolean/time 差异；可疑 request 用 ctf_save_request 保存，SQLi 交给 run_sqlmap_request。
4. SSTI：{{7*7}}, \${7*7}, <%= 7*7 %>，按模板引擎确认上下文。
5. GraphQL：introspection、field suggestion、batch/alias amplification、SQLi via args。
6. HPP/CRLF：重复参数、数组参数、header splitting、cache poisoning。
7. Prototype pollution：__proto__/constructor/prototype 到模板/RCE 或权限绕过。
8. gRPC/protobuf：反射、proto 泄露、字段 fuzz。
9. 对每项结果标注 evidence_status（hypothesis/observed/reproduced/confirmed/rejected）、confidence、证据来源和复现步骤。区分直接观察与推断，不把单次异常响应作为 confirmed。

输出 JSON: {"findings":[{"claim":"...","evidence_status":"...","confidence":"high|medium|low","source":"...","reproduction":"...","limitations":"..."}],"confirmed":[],"probable":[],"false_positive":[],"saved_requests":[],"evidence_added":[],"dead_ends_added":[],"next_round_focus":[]}. 每条 next_round_focus 必须包含 trigger、预期证据和停止条件。`
    : `对 ${target} 生成注入面测试计划与观察提示（execute=false，只规划不执行）。

Manifest: ${manifest}
Execute: false (DRY-RUN / PLAN-ONLY)
KB:
${kb}

Focus（历史焦点/路由假设/dead ends）:
${JSON.stringify(focus, null, 2)}

硬性约束：
- 当前 execute=false，严禁向 ${target} 发送任何主动 SQLi/NoSQLi/SSTI/GraphQL/HPP/CRLF/Prototype Pollution/gRPC 探测请求，也不得运行 sqlmap。
- 仅基于本地 manifest、已有参数/表单证据与 KB，列出待验证注入假设、endpoint/parameter、预期信号和停止条件，写入 next_round_focus。

输出 JSON: {"mode":"plan_only","planned_probes":[],"findings":[],"confirmed":[],"probable":[],"false_positive":[],"saved_requests":[],"evidence_added":[],"dead_ends_added":[],"next_round_focus":[]}。`,
  { label: 'injection-run', phase: '注入面验证' },
)

phase('证据写回')
const summary = await agent(
  `整理 injection 结果并写独立报告 ${reportRoot}/${caseName}/attack-injection.md。
注意：不要直接修改 ${manifest}（避免并行 worker 写冲突；由上层 ctf-attack-router 统一合并写回 manifest）。

Injection result:
${result}

只输出 JSON: {"status":"CONTINUE|DONE|EXHAUSTED","report":"<path>","evidence_added":[],"dead_ends_added":[],"next_round_focus":[]}`,
  { label: 'injection-writeback', phase: '证据写回' },
)

return { target, caseName, manifest, execute, kb, result, summary }
