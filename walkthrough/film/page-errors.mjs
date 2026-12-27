/**
 * Do `work` with a browser page, and throw what went wrong: the errors the page raised at any time until the work
 * ended, those `work` returned, and the one it threw.
 */
export async function failOnPageErrors(page, work) {
  const failures = [];
  page.on("pageerror", (error) => failures.push(String(error)));
  // `failures` is read after the wait: the page can raise an error at any time during it.
  const returned = await work().catch((error) => [error.message]);
  const errors = [...failures, ...returned];
  if (errors.length) throw new Error(errors.join("\n"));
}
