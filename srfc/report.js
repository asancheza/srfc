(() => {
  "use strict";
  const search = document.getElementById("asset-search");
  const rows = [...document.querySelectorAll(".asset-row")];
  const panels = [...document.querySelectorAll(".asset-detail")];
  const filters = [...document.querySelectorAll("[data-filter]")];
  let filter = "all";
  let selected = rows.length ? rows[0].dataset.index : null;

  function select(index) {
    selected = index;
    for (const row of rows) {
      const active = row.dataset.index === index;
      row.classList.toggle("selected", active);
      row.querySelector("button").setAttribute("aria-pressed", String(active));
    }
    for (const panel of panels) panel.hidden = panel.id !== `asset-detail-${index}`;
    document.getElementById("no-selection").hidden = index !== null;
  }

  function applyFilters() {
    const query = search.value.trim().toLowerCase();
    for (const row of rows) {
      row.hidden = !(filter === "all" || row.dataset.state === filter) ||
        !row.dataset.search.includes(query);
    }
    const visible = rows.filter(row => !row.hidden);
    document.getElementById("visible-count").textContent =
      `${visible.length} of ${rows.length} assets`;
    document.getElementById("empty-results").hidden = visible.length !== 0;
    if (!visible.some(row => row.dataset.index === selected)) {
      select(visible.length ? visible[0].dataset.index : null);
    }
  }

  search.addEventListener("input", applyFilters);
  for (const button of filters) {
    button.addEventListener("click", () => {
      filter = button.dataset.filter;
      for (const other of filters) {
        const active = other === button;
        other.classList.toggle("active", active);
        other.setAttribute("aria-pressed", String(active));
      }
      applyFilters();
    });
  }
  for (const button of document.querySelectorAll(".asset-select")) {
    button.addEventListener("click", () => select(button.dataset.index));
  }
  for (const link of document.querySelectorAll(".nav-item")) {
    link.addEventListener("click", () => {
      document.querySelectorAll(".nav-item").forEach(item =>
        item.classList.toggle("active", item === link));
    });
  }
  const webTabs = [...document.querySelectorAll("[data-web-tab]")];
  const webScreens = [...document.querySelectorAll("[data-web-screen]")];
  for (const tab of webTabs) {
    tab.addEventListener("click", () => {
      const name = tab.dataset.webTab;
      for (const other of webTabs) {
        const active = other === tab;
        other.classList.toggle("active", active);
        other.setAttribute("aria-selected", String(active));
      }
      for (const screen of webScreens) {
        screen.hidden = screen.dataset.webScreen !== name;
      }
    });
  }
  document.addEventListener("keydown", event => {
    if (event.key === "/" && !event.ctrlKey && !event.metaKey &&
        !["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) {
      event.preventDefault();
      search.focus();
    }
    if (event.key === "Escape" && document.activeElement === search) {
      search.value = "";
      applyFilters();
    }
  });
  select(selected);
})();
