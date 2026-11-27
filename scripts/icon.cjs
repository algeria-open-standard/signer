// Draws build/appicon.png (1024 px) from the seal of the standard, frontend/public/seal.svg.
// usage: PW=<path of playwright-core> node scripts/icon.cjs   (any Chromium that playwright-core can launch)
const fs = require('node:fs')
const path = require('node:path')
const { chromium } = require(process.env.PW || 'playwright-core')

;(async () => {
  const svg = fs.readFileSync(path.join(__dirname, '..', 'frontend', 'public', 'seal.svg'), 'utf8')
  const browser = await chromium.launch(process.env.PW_CHANNEL === '' ? {} : { channel: process.env.PW_CHANNEL || 'msedge' })
  const page = await browser.newPage({ viewport: { width: 1024, height: 1024 }, deviceScaleFactor: 1 })
  // a little air around the disc, as the icons of a desktop have
  await page.setContent(`<body style="margin:0;background:transparent"><div style="width:1024px;height:1024px;padding:56px;box-sizing:border-box">${svg.replace('<svg ', '<svg width="912" height="912" ')}</div></body>`)
  await page.screenshot({ path: path.join(__dirname, '..', 'build', 'appicon.png'), omitBackground: true })
  await browser.close()
  console.log('build/appicon.png drawn')
})()
