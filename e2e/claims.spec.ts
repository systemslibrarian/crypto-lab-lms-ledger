import { expect, test } from '@playwright/test';

test('signature-size claims are derived from the material the verifier consumes', async ({ page }) => {
  await page.goto('.');

  await expect(page.locator('#hss-size-example')).toContainText(
    'two h=10, w=8 LMS signature components total 2,904 bytes (~2.9 KB)',
  );
  await expect(page.locator('#hss-size-example')).toContainText(
    'the RFC 8554 HSS signature is 2,964 bytes (~3.0 KB)',
  );

  await page.getByRole('button', { name: 'Sign Message' }).click();
  const liveSize = page.locator('#live-signature-size');
  await expect(liveSize).toContainText('2336 bytes');
  await expect(liveSize).toContainText('32-byte C randomizer + 67×32 OTS + 5×32 auth path');
});

test('cited standards and parameter sets match the documents they name', async ({ page }) => {
  await page.goto('.');

  // RFC 8554 §4.3: the public key is the chain iterated 2^w - 1 times, so a
  // w=4 chain is 15 hash steps across 16 positions, not 16 steps.
  await expect(page.locator('#section-a .chain-primer-caption')).toContainText(
    '15 hash steps (16 positions, 0 to 15)',
  );

  // HSS is RFC 8554 §6. NIST SP 800-208 §6 is random number generation.
  await expect(page.getByRole('heading', { name: 'D2 \u2014 HSS structure (RFC 8554 \u00a76)' })).toBeVisible();

  // RFC 8554 Appendix F Test Case 1 is LMOTS_SHA256_N32_W8; the page signs W4.
  await expect(page.locator('#hss-transcript-scope')).toContainText(
    'Test Case 1 is the W8 parameter set (LMOTS_SHA256_N32_W8, p=34), not the W4 set this page signs with',
  );

  // CNSA 2.0 approves validated ML-DSA for firmware signing too; LMS and XMSS
  // are the ones available now. NSA CNSA 2.0 and Quantum Computing FAQ,
  // Ver. 2.2, October 2026.
  const cnsa = page.locator('#section-e');
  await expect(cnsa).toContainText('Ver. 2.2, October 2026');
  await expect(cnsa).toContainText(
    'Validated ML-DSA is approved for all signing use cases',
  );
  await expect(cnsa).not.toContainText('only approved post-quantum signature schemes');

  // CNSA 2.0 deadlines go by technology category, not system classification. The
  // 2025/2030 pair is the advisory's software- and firmware-signing row: NSA,
  // Announcing the Commercial National Security Algorithm Suite 2.0, PP-22-1338,
  // Ver. 1.0, September 2022.
  await expect(cnsa).toContainText('PP-22-1338, Ver. 1.0, September 2022');
  await expect(cnsa).toContainText(
    'support and prefer CNSA 2.0 by 2025, and exclusively use CNSA 2.0 by 2030',
  );
  await expect(cnsa).not.toContainText('depending on system classification');

  // The CNSSP 15 acquisition dates are a separate timeline, from the FAQ above.
  await expect(cnsa).toContainText(
    'by January 1, 2027, CNSA 2.0 algorithms will be required in all new acquisitions for NSS',
  );
  await expect(cnsa).toContainText(
    'By December 31, 2030, all NSS equipment and services that cannot support CNSA 2.0 must be phased out',
  );
  await expect(cnsa).toContainText('By December 31, 2031, CNSA 2.0 algorithms are mandated for use');
  await expect(cnsa).toContainText('specific deadlines are dependent on equipment type');
});

test('a changed message is rejected, and a new signature starts unverified', async ({ page }) => {
  await page.goto('.');
  const result = page.locator('#verify-result');
  const sign = page.getByRole('button', { name: 'Sign Message' });

  await sign.click();
  await page.locator('#btn-verify').click();
  await expect(result).toContainText('VALID \u2014 signature verified against public key (root)');

  // The same signature, with only the first character of the message changed.
  await page.getByRole('button', { name: 'Change one character, then verify', exact: true }).click();
  await expect(result.locator('.badge')).toContainText('INVALID \u2014 this signature was made for a different message');
  await expect(result.locator('.badge-valid')).toHaveCount(0);
  const signed = await page.locator('#verify-message').inputValue();
  await expect(result).toContainText(`Checked: \u201cX${[...signed].slice(1, 60).join('')}`);

  // The unchanged message still verifies after that.
  await page.locator('#btn-verify').click();
  await expect(result.locator('.badge-valid')).toBeVisible();

  // Signing again must not leave the old VALID badge under a new signature.
  await sign.click();
  await expect(page.locator('#sign-result-content')).toContainText('SIGNATURE PRODUCED');
  await expect(result).toBeHidden();
  await expect(page.locator('#sign-result-content .result-row', { hasText: 'Leaf index' })).toContainText('1');
  await expect(result).toBeHidden();
});

for (const width of [380, 320]) {
  test(`the signed page fits a ${width}px screen and shows all 16 chain positions`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('.');
    // A long word, such as a SHA-256 digest, must wrap wherever the page repeats it.
    await page.locator('#sign-message').fill('9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08');
    await page.getByRole('button', { name: 'Sign Message' }).click();
    const row = page.locator('#sign-walkthrough .chain-row').first();
    await expect(row).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);

    await expect(row.locator('.chain-node')).toHaveCount(16);
    const track = await row.locator('.chain-track').evaluate((el) => [el.scrollWidth, el.clientWidth]);
    expect(track[0], 'the chain must not need sideways scrolling').toBeLessThanOrEqual(track[1]);

    await page.getByRole('button', { name: 'Change one character, then verify', exact: true }).click();
    await expect(page.locator('#verify-result')).toContainText('Checked: \u201cXf86d08');
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  });
}
