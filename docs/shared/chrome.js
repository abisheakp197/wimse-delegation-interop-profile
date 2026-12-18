(function () {
  const path = window.location.pathname;
  const page = document.body.dataset.page || "";
  const title = document.body.dataset.title || "WIMSE Toolbox";

  const links = [
    {
      label: "Ezell Applied Intelligence",
      href: "https://www.webmethodman.com/p/ezell-applied-intelligence",
      key: "brand",
      iconSrc: "../shared/EAI-logo-t-transl.png",
    },
    { label: "Toolbox", href: "https://www.webmethodman.com/p/toolbox", key: "toolbox" },
    { label: "Vector Explorer", href: "../vectors/index.html", key: "vectors" },
    { label: "Header Calculator", href: "../calculator/index.html", key: "calculator" },
    {
      label: "GitHub Repo",
      href: "https://github.com/webMethodMan/wimse-delegation-interop-profile",
      key: "repo",
    },
  ];

  const navHtml = links
    .map((l, idx) => {
      const active =
        l.key === page ||
        (l.key !== "toolbox" &&
          l.key !== "brand" &&
          l.key !== "repo" &&
          path.includes(`/${l.key}/`));
      const currentAttr = active ? ' aria-current="page"' : "";
      const sep = idx === 0 ? "" : `<span class="sep">&middot;</span>`;

      if (l.iconSrc) {
        return (
          `${sep}` +
          `<a href="${l.href}" class="site-nav-icon-link" title="${l.label}"${currentAttr}>` +
          `<img class="site-nav-icon" src="${l.iconSrc}" alt="${l.label}" onerror="this.style.display='none'">` +
          `<span class="sr-only">${l.label}</span>` +
          `</a>`
        );
      }

      return `${sep}<a href="${l.href}"${currentAttr}>${l.label}</a>`;
    })
    .join("");

  const header = document.getElementById("site-header");
  if (header) {
    header.className = "site-header";
    header.innerHTML = `
      <div class="site-header-inner">
        <h1>${title}</h1>
        <p class="site-subtitle">
          Interactive reference utility for <code>draft-ezell-wimse-delegation-interop-profile</code>
          <nav class="site-nav" aria-label="Toolbox navigation">${navHtml}</nav>
        </p>
      </div>`;
  }

  const footer = document.getElementById("site-footer");
  if (footer) {
    footer.className = "site-footer";
    footer.innerHTML = `
      <div><a href="https://www.webmethodman.com/p/toolbox">&larr; Back to webmethodman.com/p/toolbox</a></div>
      <div>Zero external dependencies &middot; Runs locally in your browser &middot; Provided &ldquo;as is&rdquo; without warranty</div>`;
  }
})();
