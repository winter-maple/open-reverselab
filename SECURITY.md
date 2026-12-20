# Security and privacy

## 适用范围与授权使用

`open-reverselab` 是面向**合法授权安全研究、CTF 演练、防御性恶意样本分析与逆向工程教学**的开源逆向实验环境、可执行知识库与 MCP 工具集。公开/私有数据边界详见 [PUBLICATION.md](PUBLICATION.md)。

## 支持版本

安全修复仅合入 `main` 分支上的最新 `2.x` 版本线：

| 版本 | 支持状态 |
| --- | --- |
| `2.x`（`main`） | 支持 |
| `< 2.0` | 不再支持 |

## 漏洞报告与隐私边界

如发现本仓库自身的安全问题（例如路径边界绕过、命令注入、子进程/重定向处理缺陷、NTFS Junction 穿透、VitePress 站点 XSS 等），请**不要在公开 Issue 中披露利用细节**，而是通过 GitHub Security Advisory 私下提交（附最小复现步骤、受影响文件/工具路径与影响说明）：

- <https://github.com/winter-maple/open-reverselab/security/advisories/new>

不要在任何公开 Issue 或 Pull Request 中粘贴真实凭据、目标数据、未公开漏洞或个人信息。本仓库只接受可公开复用的框架、模板和合成测试数据（如 `example.com` / `127.0.0.1` 占位符）。以下内容不得提交：

- `.env`、API key、token、Cookie、私钥、抓包中的认证头；
- 真实目标域名/IP、客户或比赛私有题目数据；
- 用户目录、绝对工作区路径、用户名、邮箱、手机号；
- `samples/`、`cases/`、`exports/`、`reports/` 中的实际任务产物；
- 受第三方许可限制的工具二进制或样本。

提交前运行：

```powershell
python scripts/misc/public_release_check.py
```

## 滥用举报

如发现本项目或其知识库内容被用于未授权攻击、拒绝服务、恶意软件投放，或被第三方包装为收费服务并冒用本项目名义，请通过同一 GitHub Security Advisory 渠道私下举报，**标题前缀 `[abuse]`**。

举报属实且内容处于维护者控制范围内时，维护者可以更新、加注或移除相关内容。本项目不监控第三方使用，也不对第三方行为承担责任；接收举报不构成对相关行为承担责任的自认。

---

## Security Policy (English)

### Scope & Authorized Use

`open-reverselab` is an open-source reverse-engineering lab, executable knowledge base, and MCP toolset designed strictly for **authorized security research, CTF training, defensive malware analysis, and educational reverse engineering**.

For public/private data boundaries in this repository, see [PUBLICATION.md](PUBLICATION.md).

### Supported Versions

Security fixes are applied to the latest `2.x` release line on `main`:

| Version | Supported |
| --- | --- |
| `2.x` (`main`) | Yes |
| `< 2.0` | No |

### Reporting a Vulnerability

If you discover a security issue in `open-reverselab` itself (for example: path-boundary bypass, command injection, unsafe subprocess/redirect handling, NTFS junction traversal, or VitePress site XSS):

1. **Do not open a public Issue** with working exploit details.
2. Submit a private report via GitHub Security Advisories:
   <https://github.com/winter-maple/open-reverselab/security/advisories/new>
3. Include a minimal reproduction, affected file/tool path, and impact summary.

### Privacy Boundaries

This repository only accepts publicly reusable frameworks, templates, and synthetic test data (using `example.com` / `127.0.0.1` placeholders). The following must **never** be committed or posted in public issues / PRs:

- `.env` files, API keys, tokens, cookies, private keys, authentication headers;
- Real target domain names / IPs, client or competition proprietary data;
- User directories, absolute workspace paths, usernames, emails, phone numbers;
- Actual task artifacts in `samples/`, `cases/`, `exports/`, `reports/`;
- Tool binaries or samples restricted by third-party licenses.

Before committing, run:

```powershell
python scripts/misc/public_release_check.py
```

### Abuse Reporting

If you find that this project or its knowledge-base content is being used for
unauthorized access, denial-of-service, malware deployment, or is being
repackaged for a fee under this project's name, report it privately through the
same GitHub Security Advisory channel with the **subject prefix `[abuse]`**.

Where a report is substantiated and the content is within the maintainers'
control, the maintainers may update, annotate, or remove it. The project does
not monitor third-party use and assumes no responsibility for third-party
conduct; receipt of a report is not an admission of responsibility.
