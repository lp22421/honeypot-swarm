// 用本机 Edge 登录并截图（不需要下载浏览器）
// 用法：node scripts/shot.mjs <输出目录> [页面路径...]
// 页面路径示例： "#/sessions/1?tab=agents"
import { chromium } from 'playwright-core'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'

const outDir = process.argv[2] ?? 'shots'
const paths = process.argv.slice(3)
const base = process.env.BASE ?? 'http://127.0.0.1:8000'
const user = process.env.DOPS_USER ?? 'admin'
const pass = process.env.DOPS_PASS ?? 'admin123'

mkdirSync(outDir, { recursive: true })

const browser = await chromium.launch({
  executablePath: 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  headless: true,
  args: ['--no-sandbox'],
})
const ctx = await browser.newContext({ viewport: { width: 1680, height: 2000 } })
const page = await ctx.newPage()

await page.goto(`${base}/#/login`, { waitUntil: 'networkidle' })
await page.fill('input[autocomplete="username"]', user)
await page.fill('input[type="password"]', pass)
await page.click('button.submit')
await page.waitForURL(/#\/sessions/, { timeout: 15000 })
await page.waitForTimeout(1200)

for (const p of paths) {
  const name = p.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').slice(0, 60) || 'page'
  await page.goto(`${base}/${p}`, { waitUntil: 'networkidle' })
  await page.waitForTimeout(1500)
  if (process.env.CLICK) {
    await page.click(process.env.CLICK)
    await page.waitForTimeout(500)
  }
  const file = join(outDir, `${name}.png`)
  const target = process.env.TARGET_TEXT
  if (target) {
    const el = page.locator('.card').filter({ hasText: target }).first()
    await el.scrollIntoViewIfNeeded()
    await page.waitForTimeout(400)
    await el.screenshot({ path: file })
  } else {
    await page.screenshot({ path: file, fullPage: process.env.FULL === '1' })
  }
  console.log('shot', file)
}

await browser.close()
