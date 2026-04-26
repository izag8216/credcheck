# CREDCHECK

[![header](https://raw.githubusercontent.com/izag8216/credcheck/master/assets/header.svg)](https://github.com/izag8216/credcheck)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-DC143C?style=for-the-badge)](LICENSE)
[![PyPI](https://img.shields.io/badge/PyPI-v0.1.0-blue?style=for-the-badge&logo=pypi&logoColor=white)](https://pypi.org/project/credcheck)
[![macOS](https://img.shields.io/badge/macOS-ready-red?style=for-the-badge&logo=apple&logoColor=white)](https://apple.com)

**credcheck**は、APIキー、JWTトークン、パスワード、秘密鍵、その他の機密情報をコードベースから検出するローカル秘匿情報スキャナーです。オフライン動作、.gitignore対応、pre-commitフック統合を備えています。

## 機能

- **包括的パターン検出** -- AWS/GCP/OpenAI/GitHub/Slack/Stripe トークン、JWT、秘密鍵、DB接続URL 등을検出
- **重要度フィルタリング** -- `--severity high` で高リスクな発見のみにフォーカス
- **Gitignore対応** -- .gitignoreパターンを自動尊重
- **シークレットマスク** -- 自動バックアップ付きでインプレースマスク
- **Pre-commit統合** -- ワンコマンドでフックインストール
- **CI/CD対応** -- 自動化のためのJSON出力形式
- **ホワイトリスト対応** -- カスタムパターンで誤検出を抑制

## インストール

### pipx (推奨)
```bash
pipx install credcheck
```

### pip
```bash
pip install credcheck
```

### ソースから
```bash
git clone https://github.com/izag8216/credcheck.git
cd credcheck
pip install -e .
```

## 使い方

### スキャン
```bash
credcheck scan ./src --severity high
```

### JSONレポート出力
```bash
credcheck scan . --format json --output report.json
```

### インプレースマスク
```bash
credcheck mask ./src --in-place --backup
```

### Pre-commitフックインストール
```bash
credcheck hook install --pre-commit
```

## 検出パターン

| カテゴリ | 種類 |
|---------|------|
| クラウド | AWS アクセスキー、AWS シークレット、GCP APIキー |
| 認証トークン | JWTトークン、Bearerトークン、Authorizationヘッダー |
| 秘密鍵 | RSA、EC、OpenSSH、PGP 秘密鍵 |
| APIキー | OpenAI、GitHub、Slack、Stripe、SendGrid、Twilio、Discord |
| データベース | PostgreSQL、MySQL、MongoDB、Redis 接続URL |
| 汎用 | パスワード代入、シークレットトークン、APIキー代入 |

## 開発

```bash
git clone https://github.com/izag8216/credcheck
cd credcheck
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check src/ tests/ && pytest
```

## ライセンス

MIT License -- 詳細は [LICENSE](LICENSE) をご覧ください。
