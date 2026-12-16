# 启动后端（自动把本地 deps 目录加入 PYTHONPATH）
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PYTHONPATH = "$here;$here\deps"
Set-Location $here

Write-Host "[*] 启动 DeceptionOps API  ->  http://127.0.0.1:8000" -ForegroundColor Cyan
Write-Host "[*] 接口文档                ->  http://127.0.0.1:8000/docs" -ForegroundColor Cyan
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
