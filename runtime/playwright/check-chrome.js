// Launch the installed Chrome through playwright-core (no bundled browser download),
// load an in-memory page only, read its title, close. No network target.
const { chromium } = require("playwright-core");
function findChrome() {
  if (process.env.VERDICT_CHROME) return process.env.VERDICT_CHROME;
  const fs = require("fs"), path = require("path"), os = require("os");
  const names = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"];
  for (const dir of (process.env.PATH || "").split(path.delimiter)) {
    for (const n of names) { const p = path.join(dir, n); if (fs.existsSync(p)) return p; }
  }
  const local = path.join(os.homedir(), ".local", "bin", "google-chrome");
  return fs.existsSync(local) ? local : undefined;
}

(async () => {
  const exe = findChrome();
  const browser = await chromium.launch({ executablePath: exe, headless: true,
                                          args: ["--no-sandbox"] });
  const page = await browser.newPage();
  await page.setContent("<title>verdict-chrome-ok</title><p>ok</p>");
  console.log("title:", await page.title());
  await browser.close();
})().catch((e) => { console.error("FAILED:", e.message.split("\n")[0]); process.exit(1); });
