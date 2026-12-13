const form = document.querySelector("#session-form");
const sessionInput = document.querySelector("#session-key");
const confirmButton = document.querySelector("#confirm-button");

const ACCOUNT_SCOPE_KEY = "fudario_account_scope";

async function resetBrowserAccountCache(nextScope) {
  try {
    const prevScope = localStorage.getItem(ACCOUNT_SCOPE_KEY);
    sessionStorage.clear();
    if (prevScope !== nextScope) {
      localStorage.clear();
      if (typeof indexedDB !== "undefined" && typeof indexedDB.databases === "function") {
        const dbs = await indexedDB.databases();
        await Promise.all(
          dbs
            .filter((db) => db && db.name)
            .map(
              (db) =>
                new Promise((resolve) => {
                  const req = indexedDB.deleteDatabase(db.name);
                  req.onsuccess = () => resolve();
                  req.onerror = () => resolve();
                  req.onblocked = () => resolve();
                }),
            ),
        );
      }
    }
    if (nextScope) {
      localStorage.setItem(ACCOUNT_SCOPE_KEY, nextScope);
    }
  } catch {
    // Ignore browser storage restrictions in private mode.
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const sessionKey = sessionInput.value.trim();
  sessionInput.setCustomValidity(sessionKey ? "" : "请输入有效的 SessionKey。");
  if (!form.reportValidity()) return;

  confirmButton.disabled = true;
  try {
    const response = await fetch("/_fudario/api/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionKey }),
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(result.error || "SessionKey 验证失败，请重试。");
    }
    await resetBrowserAccountCache(result.accountScope || "");
    sessionInput.value = "";
    window.location.replace(result.redirectTo || "/new");
  } catch (error) {
    sessionInput.setCustomValidity(error.message || "请求失败。");
    form.reportValidity();
  } finally {
    confirmButton.disabled = false;
  }
});

sessionInput.addEventListener("input", () => sessionInput.setCustomValidity(""));
