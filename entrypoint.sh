#!/bin/sh
set -e

echo "[entrypoint] 数据库迁移..."
if alembic upgrade head; then
  echo "[entrypoint] 迁移完成"
else
  echo "[entrypoint] 迁移失败（可能是首次无 revision），继续启动" >&2
fi

exec "$@"
