# 海风论坛

一个极轻量的论坛，零第三方依赖，使用 Node.js 内置 `node:sqlite`。

## 功能

- 用户注册 / 登录 / 退出（scrypt 密码哈希 + HttpOnly Cookie 会话）
- 版块（首次启动自动创建：公告 / 闲聊 / 技术 / 问答）
- 发帖、回帖、浏览量统计
- 最新动态展示
- 响应式深色界面

## 本地运行

需要 Node.js >= 22.5：

```bash
node server.js
# 默认监听 3000，数据文件写在 ./data/forum.sqlite
PORT=8080 node server.js
```

## 部署到 Hostless

1. 代码推送到 GitHub 仓库
2. Hostless → New App → 选择该仓库
3. Build 方式选 Dockerfile（node:22-alpine）
4. 端口填 3000
5. 数据目录：`/app/data`（SQLite 文件）

## 注意

- 数据存在容器内 `/app/data/forum.sqlite`。若要持久化，需在该路径挂载持久卷，否则容器重建后数据会清空。
- 无第三方依赖，`npm install` 不是必需的。
