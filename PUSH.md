# 推送到 GitHub

仓库已在本地 `git init` 并提交完毕（19 个文件，464 KB）。

## 方式 1：网页建仓 + 本地 push（推荐）

1. 在 GitHub 新建仓库，名称填 **`Sharp_R3_SH_04L提权方案`**
   - 不要勾选 "Add a README"（本地已有）
2. 在本目录执行：

```bash
git remote add origin https://github.com/<你的账号>/Sharp_R3_SH_04L提权方案.git
git push -u origin main
```

> 若默认分支是 `master`，先 `git branch -M main`。

## 方式 2：用 token 直接建仓

```bash
# 需要 repo 权限的 PAT
curl -H "Authorization: token <TOKEN>" \
     -d '{"name":"Sharp_R3_SH_04L提权方案","private":false}' \
     https://api.github.com/user/repos

git remote add origin https://<TOKEN>@github.com/<账号>/Sharp_R3_SH_04L提权方案.git
git push -u origin main
```

## 说明

- 中文仓库名 GitHub 支持，URL 会自动编码为
  `Sharp_R3_SH_04L%E6%8F%90%E6%9D%83%E6%96%B9%E6%A1%88`
- 大文件（`kernel.elf`、`boot_*.bin`、`*.tar.gz`）已被 `.gitignore` 排除
- 凭证目录 `.dsh-ssh/`、`gh_token.txt` 已排除
