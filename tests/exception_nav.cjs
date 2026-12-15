'use strict';
// The Exceptions tab opens with one card per host, laid out like Settings.
// showRow(root, text): open the host page that shows a row with this text (rendered text, not the
// content of a closed disclosure); stays put when such a row is already on screen. root is a Page or Frame.
async function showRow(root, text) {
  const shown = () => root.locator('#exception-list').evaluate((n, t) => !n.hidden && [...n.querySelectorAll('tr')].some(tr => tr.innerText.includes(t)), text);
  if (await shown()) return;
  if (await root.locator('#exception-back').isVisible()) await root.locator('#exception-back').click();
  const nav = root.locator('#exception-hosts');
  if (!await nav.isVisible()) throw new Error('host cards not shown (search or filter set?) while looking for ' + text);
  const n = await nav.locator('.settings-item').count();
  for (let i = 0; i < n; i++) {
    await nav.locator('.settings-item').nth(i).click();
    if (await shown()) return;
    await root.locator('#exception-back').click();
  }
  throw new Error('no host page lists ' + text);
}
module.exports = {showRow};
