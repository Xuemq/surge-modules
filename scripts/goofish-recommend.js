// Original project code. Preserve the existing jq operation: clear ALL recommendation cards.
// Exact URL scope and a finite 2 MiB limit are enforced by the module.
// Missing/unexpected data and malformed JSON pass through unchanged.
(() => {
  let result = {};
  try {
    const body = JSON.parse($response.body);
    if (body && typeof body === "object" && !Array.isArray(body) &&
        body.data && typeof body.data === "object" && !Array.isArray(body.data)) {
      body.data.cardList = [];
      result = { body: JSON.stringify(body) };
    }
  } catch (_) {
    // Do not log potentially private response data.
  }
  $done(result);
})();
