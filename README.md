# 海风论坛 v2

一个极轻量的论坛，**零第三方依赖**，仅使用 Node.js 内置模块（`node:sqlite`、`node:http` 等）。

## 功能

### 基础
- 用户注册 / 登录 / 退出（scrypt 密码哈希 + HttpOnly Cookie 会话）
- 版块（首次启动自动创建：公告 / 闲聊 / 技术 / 问答）
- 发帖、回帖、浏览量统计
- 响应式深色界面，卡片阴影 / 圆角 / 悬停过渡，用户名旁字母头像（颜色由用户名 hash 决定）

### v2 新增
- **分页**：首页与版块主题列表每页 20 帖
- **Markdown**：发帖 / 回帖支持 `**粗体**`、`*斜体*`、`` `行内码` ``、` ```代码块``` `（带简单语法着色）、`[链接](https://…)`（仅允许 http/https，自动 `rel="nofollow"`）；先 HTML 转义再渲染，防 XSS
- **搜索**：`/search?q=关键词`，按标题 + 正文全文检索
- **管理后台 `/admin`**：首个注册用户自动成为管理员；支持删除主题 / 回帖、置顶主题（列表最前）、封禁用户（封禁后无法登录与发言）、新增 / 修改版块
- **安全加固**：
  - 会话 7 天过期（`sessions.expires_at`，过期即失效）
  - 所有 POST 表单带 CSRF token（会话内随机 token，匿名用户用双提交 Cookie），校验失败返回 403
  - 频率限制：同一用户 60 秒内限 1 次发帖 / 回帖；同一 IP 10 分钟内限 10 次写操作，超限返回 429
- 旧数据库自动迁移（`ALTER TABLE ... ADD COLUMN`，用 try/catch 包裹，已存在的旧库可继续使用）

## 环境变量

| 变量 | 说明 | 默认值 |
|------|------|--------|
| `PORT` | 监听端口 | `3000` |
| `DATA_DIR` | 数据目录（SQLite 文件所在） | `./data` |
| `ADMIN` | 指定用户名，存在时自动提升为管理员 | 空 |

## 本地运行

需要 Node.js >= 22.5（使用内置 `node:sqlite`）：

```bash
node server.js
# 默认监听 3000，数据文件写在 ./data/forum.sqlite
PORT=8080 DATA_DIR=/tmp/forum-data node server.js
```

零依赖，无需 `npm install`。

## Docker 部署

```bash
docker build -t haifeng-forum .
docker run -d -p 3000:3000 -v forum-data:/app/data haifeng-forum
```

## 部署到 Hostless

1. 代码推送到 GitHub 仓库
2. Hostless → New App → 选择该仓库
3. Build 方式选 Dockerfile（node:22-alpine）
4. 端口填 3000
5. 数据目录：`/app/data`（SQLite 文件）

## 注意

- 数据存在容器内 `/app/data/forum.sqlite`。若要持久化，需在该路径挂载持久卷，否则容器重建后数据会清空。
- 所有输出均经 HTML 转义，Markdown 渲染器先转义再处理标记，链接仅允许 http/https。
- 请求 body 限制约 200 KB，超限自动断开。

## 更新日志

### v2.0.0
- 首页与版块分页（每页 20 帖）
- Markdown 渲染（自研安全渲染器，代码块语法着色）
- 搜索页 `/search`
- 管理后台 `/admin`（删除 / 置顶 / 封禁 / 版块管理），首个注册用户自动为管理员
- 会话 7 天过期、CSRF token、发帖频率限制
- 界面重写：更精致的深色排版、字母头像、代码块等宽样式
- 旧库自动迁移兼容

### v1.0.0
- 初版：注册登录、版块、发帖回帖、浏览量、深色响应式界面
