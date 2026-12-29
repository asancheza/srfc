(() => {
  "use strict";
  const status = document.getElementById("copy-status");
  let clearStatus;
  for (const button of document.querySelectorAll("[data-copy]")) {
    button.addEventListener("click", async () => {
      const text = document.getElementById(button.dataset.copy).textContent;
      try {
        if (!navigator.clipboard) throw new Error("Clipboard API unavailable");
        await navigator.clipboard.writeText(text);
        status.textContent = "Command copied. Review the domain and scope before running.";
      } catch (error) {
        console.warn("srfc: clipboard copy failed", error);
        status.textContent = "Clipboard unavailable. Select the command and copy it manually.";
      }
      clearTimeout(clearStatus);
      clearStatus = setTimeout(() => { status.textContent = ""; }, 5500);
    });
  }
  const domain = document.getElementById("target-domain");
  if (!domain) return;
  const output = document.getElementById("generated-command");
  const note = document.getElementById("command-note");
  const error = document.getElementById("domain-error");
  const modes = [...document.querySelectorAll("[data-mode]")];
  const flags = {
    discovery: "",
    active: " --active --authorized --ports 22,80,443,8080,8443",
    nmap: " --active --authorized --nmap --ports 22,80,443,8080,8443",
    company: " --company",
  };
  const notes = {
    discovery: "Queries public certificate, DNS, routing, and registration services. No target service connections.",
    active: "Run only with permission. Checks the explicit seed's current public IPs, not discovered subdomains, historical addresses, or entire network ranges.",
    nmap: "Requires Nmap installed locally. Adds version-light service probes only to authorized TCP endpoints found open. Fingerprints are not verified vulnerabilities.",
    company: "Adds domain registration and DMARC, MTA-STS, and TLS reporting DNS. Public website GET requests remain disabled.",
  };
  let selected = "discovery";
  function update() {
    const host = domain.value.trim().toLowerCase().replace(/\.$/, "");
    const valid = host.length <= 253 && host.includes(".") && host.split(".").every(
      label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)
    ) && !host.split(".").every(label => /^\d+$/.test(label));
    error.hidden = valid;
    domain.setAttribute("aria-invalid", String(!valid));
    const copy = document.querySelector('[data-copy="generated-command"]');
    copy.disabled = !valid;
    output.textContent = valid
      ? `.venv/bin/srfc ${host}${flags[selected]} -o report`
      : "Enter a valid authorized domain above.";
    note.textContent = notes[selected];
  }
  domain.addEventListener("input", update);
  for (const button of modes) {
    button.addEventListener("click", () => {
      selected = button.dataset.mode;
      for (const other of modes) {
        const active = other === button;
        other.classList.toggle("active", active);
        other.setAttribute("aria-pressed", String(active));
      }
      update();
    });
  }
  update();
})();
