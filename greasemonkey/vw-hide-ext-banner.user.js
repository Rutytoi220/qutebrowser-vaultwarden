// ==UserScript==
// @name        Hide Vaultwarden Browser Extension Banner
// @match       https://vaultwarden.example.invalid/*
// @grant       none
// ==/UserScript==
(() => {
    const hideBanner = () => {
        document.querySelectorAll("bit-banner").forEach((el) => {
            const txt = (el.textContent || "").toLowerCase();
            if (txt.length < 250 && txt.includes("browser extension")) {
                el.style.display = "none";
            }
        });
    };
    const obs = new MutationObserver(hideBanner);
    obs.observe(document.documentElement, { childList: true, subtree: true });
    hideBanner();
})();
